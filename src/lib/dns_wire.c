#define OPENSSL_SUPPRESS_DEPRECATED 1
#include "dns_wire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <time.h>
#include <assert.h>
#include <math.h>
#include <ctype.h>
#include <limits.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#define LOG_EMERG   0
#define LOG_ALERT   1
#define LOG_CRIT    2
#define LOG_ERR     3
#define LOG_WARNING 4
#define LOG_NOTICE  5
#define LOG_INFO    6
#define LOG_DEBUG   7
#define syslog(prio, ...) ((void)0)
#else
#include "dns_log.h"
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#endif
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/md5.h>
#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/ec.h>
#include <openssl/objects.h>
#include <openssl/asn1.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include "dns_utils.h"
#include "dns_dnssec_key.h"
#include "dns_zone_parser.h"



// ============================================================================
// 5. 名前圧縮アルゴリズム (FNV-1a, Branchless, 無限ループ防御)
// ============================================================================
void compress_ctx_init(compress_ctx_t *ctx) {
    if (!ctx) return;
    memset(ctx, 0, sizeof(*ctx));
    ctx->current_generation = 1;
}

void compress_ctx_init_packet(compress_ctx_t *ctx) {
    if (!ctx) return;
    ctx->current_generation++;
    if (ctx->current_generation == 0) {
        memset(ctx->table, 0, sizeof(ctx->table));
        ctx->current_generation = 1;
    }
}


/* Is the name at `offset` (before `end`) the same as `name`?  `end` is where the next octet is written: an entry of the table can be older than a part of the
 * answer that was taken back, and what is at or after `end` is not part of the answer (RFC 1035 §4.1.4: a pointer goes to a PRIOR occurrence). */
static inline bool suffix_equals(const uint8_t *packet_buf, uint16_t offset, uint16_t end, const uint8_t *name) {
    const uint8_t *p = packet_buf + offset;
    const uint8_t *const stop = packet_buf + end;
    const uint8_t *n = name;

    while (*n != 0) {
        if (p >= stop) return false;
        // パケット側が圧縮ポインタの場合はジャンプ
        if ((*p & 0xC0) == 0xC0) {
            uint16_t next_offset = ((*p & 0x3F) << 8) | *(p + 1);
            // 無限ループや未来へのジャンプを防止 (オフセットが真に減少すること)
            if (next_offset >= offset) return false;
            offset = next_offset;
            p = packet_buf + offset;
            continue;
        }

        // ラベル長の比較
        if (*p != *n) return false;
        
        uint8_t len = *p;
        p++; n++;

        // ラベルの文字列比較 (case-insensitive)
        for (uint8_t i = 0; i < len; i++) {
            uint8_t c1 = *p++;
            uint8_t c2 = *n++;
            if (c1 >= 'A' && c1 <= 'Z') c1 |= 0x20;
            if (c2 >= 'A' && c2 <= 'Z') c2 |= 0x20;
            if (c1 != c2) return false;
        }
    }

    // name 側が終端(0)に達した場合、パケット側も最終的に 0 に到達しなければならない
    while (p < stop && (*p & 0xC0) == 0xC0) {
        uint16_t next_offset = ((*p & 0x3F) << 8) | *(p + 1);
        if (next_offset >= offset) return false;
        offset = next_offset;
        p = packet_buf + offset;
    }
    
    return p < stop && *p == 0;
}

int compress_name(uint8_t *packet_buf, uint16_t *offset, const uint8_t *name, compress_ctx_t *ctx, size_t max_len) {
    const uint8_t *labels[128];
    int label_count = 0;
    const uint8_t *s = name;
    
    while (*s != 0) {
        if (label_count >= 127) return -1;
        labels[label_count++] = s;
        s += 1 + *s;
    }
    
    uint32_t hashes[128];
    uint32_t current_hash = 2166136261u;
    
    for (int i = label_count - 1; i >= 0; i--) {
        const uint8_t *label = labels[i];
        uint8_t len = *label;
        for (int j = len; j > 0; j--) {
            uint8_t c = label[j];
            if (c >= 'A' && c <= 'Z') c |= 0x20;
            current_hash ^= c;
            current_hash *= 16777619u;
        }
        current_hash ^= len;
        current_hash *= 16777619u;
        hashes[i] = current_hash;
    }
    
    for (int i = 0; i < label_count; i++) {
        const uint8_t *label = labels[i];
        uint32_t hash = hashes[i];
        size_t idx = hash & COMPRESS_HASH_MASK;
        bool compressed = false;
        
        // 1. 既存の圧縮ポインタを検索
        for (int k = 0; k < MAX_PROBE_DEPTH; k++) {
            compress_entry_t *entry = &ctx->table[(idx + k) & COMPRESS_HASH_MASK];
            if (entry->generation != ctx->current_generation) break;
            
            // 【重要】自分自身または未来のオフセットを指している場合は絶対に無視する
            if (entry->offset >= *offset || entry->offset >= 0x4000) continue; 
            
            if (entry->hash == hash && suffix_equals(packet_buf, entry->offset, *offset, label)) {
                if ((size_t)(*offset + 2) > max_len) return -1;
                uint16_t ptr = 0xC000 | entry->offset;
                packet_buf[(*offset)++] = ptr >> 8;
                packet_buf[(*offset)++] = ptr & 0xFF;
                compressed = true;
                break;
            }
        }
        if (compressed) return 0;
        
        // 2. 見つからなかったので、現在の *offset を「現在のラベル開始位置」として記憶
        uint16_t label_start_offset = *offset;

        uint8_t len = *label;
        if ((size_t)(*offset + 1 + len) > max_len) return -1;
        packet_buf[(*offset)++] = len;
        for (uint8_t k = 1; k <= len; k++) {
            packet_buf[(*offset)++] = label[k];
        }

        // 3. ラベルを書き込んだ後（あるいは確定した位置）でハッシュテーブルに登録する
        if (label_start_offset < 0x4000) {
            for (int k = 0; k < MAX_PROBE_DEPTH; k++) {
                compress_entry_t *entry = &ctx->table[(idx + k) & COMPRESS_HASH_MASK];
                // すでに登録済みの場合はスキップ
                if (entry->generation == ctx->current_generation && entry->hash == hash && entry->offset == label_start_offset) {
                    break;
                }
                if (entry->generation != ctx->current_generation) {
                    entry->generation = ctx->current_generation;
                    entry->hash = hash;
                    entry->offset = label_start_offset; // 最新の確実なオフセットを登録
                    break;
                }
            }
        }
    }
    
    if ((size_t)(*offset + 1) > max_len) return -1;
    packet_buf[(*offset)++] = 0;
    return 0;
}

void register_wire_name_for_compression(const uint8_t *packet_buf, size_t buf_len, uint16_t start_offset, compress_ctx_t *ctx) {
    if (!packet_buf || !ctx) return;
    // 1. ラベルの開始オフセットを列挙する (compress_name()のlabels[]収集ループと同じ考え方だが、
    //    ソースは独立したnameバッファではなく packet_buf 内の既存バイト列)
    uint16_t label_offsets[128];
    int label_count = 0;
    size_t p = start_offset;
    for (;;) {
        if (p >= buf_len) return;       // 名前が buf_len の中で終わらない (読み進めるとバッファの外)。登録しないで戻る
        if (packet_buf[p] == 0) break;
        if (label_count >= 127) return; // 異常に長い名前は無視 (安全側)
        if (p >= 0x4000) return;        // 圧縮ポインタで表現できない範囲は登録不要
        // 圧縮ポインタ / 拡張ラベル (上位 2 ビットが 0 でない) は長さではない (RFC 1035 §4.1.4)。
        // 長さとして読み進めると、コピーした質問の外 (バッファの外) を読む。登録しないで戻る。
        if ((packet_buf[p] & 0xC0) != 0) return;
        if (p + 1 + packet_buf[p] >= buf_len) return;   // ラベルとその次の長さオクテットが buf_len の中にある
        label_offsets[label_count++] = (uint16_t)p;
        p += 1 + packet_buf[p];
    }

    // 2. compress_name() と全く同じ手順でハッシュを計算する
    //    (ルート側から遡って計算し、labels[i] はそのラベルを"根"とする残りの名前のハッシュを持つ)
    uint32_t hashes[128];
    uint32_t current_hash = 2166136261u;
    for (int i = label_count - 1; i >= 0; i--) {
        uint16_t off = label_offsets[i];
        uint8_t len = packet_buf[off];
        for (int j = len; j > 0; j--) {
            uint8_t c = packet_buf[off + j];
            if (c >= 'A' && c <= 'Z') c |= 0x20;
            current_hash ^= c;
            current_hash *= 16777619u;
        }
        current_hash ^= len;
        current_hash *= 16777619u;
        hashes[i] = current_hash;
    }

    // 3. compress_name() のステップ3と同じテーブル登録ロジック (書き込みは一切行わない)
    for (int i = 0; i < label_count; i++) {
        uint16_t off = label_offsets[i];
        uint32_t hash = hashes[i];
        size_t idx = hash & COMPRESS_HASH_MASK;
        for (int k = 0; k < MAX_PROBE_DEPTH; k++) {
            compress_entry_t *entry = &ctx->table[(idx + k) & COMPRESS_HASH_MASK];
            if (entry->generation == ctx->current_generation && entry->hash == hash && entry->offset == off) {
                break; // 登録済み
            }
            if (entry->generation != ctx->current_generation) {
                entry->generation = ctx->current_generation;
                entry->hash = hash;
                entry->offset = off;
                break;
            }
        }
    }
}

// ============================================================================
// 6. AXFR クライアント & ワイヤーデシリアライザ (スタック安全・バグ修正済)
// ============================================================================


int skip_name_inplace(const uint8_t *packet, size_t packet_len, size_t *offset) {
    while (1) {
        if (*offset >= packet_len) return -1;
        uint8_t raw = packet[*offset];
        uint8_t label_type = raw & 0xC0;
        if (label_type == 0xC0) {
            if (*offset + 2 > packet_len) return -1;
            *offset += 2; break;
        } else if (label_type == 0x00) {
            uint8_t len = raw;
            if (len > 63) return -1;
            if (len == 0) { (*offset)++; break; }
            *offset += 1 + len;
        } else {
            return -1;
        }
    }
    return 0;
}

bool ixfr_request_client_serial(const uint8_t *req, size_t req_len, size_t q_end, uint32_t *serial) {
    if (!req || req_len < DNS_HEADER_SIZE) return false;
    uint16_t ancount = (uint16_t)((req[6] << 8) | req[7]);
    uint16_t nscount = (uint16_t)((req[8] << 8) | req[9]);
    if (nscount == 0) return false;
    size_t p = q_end, next_p;
    for (uint16_t i = 0; i < ancount; i++) {
        if (skip_wire_name(req, req_len, p, &next_p) != 0 || next_p + 10 > req_len) return false;
        p = next_p + 10 + (size_t)((req[next_p + 8] << 8) | req[next_p + 9]);
        if (p > req_len) return false;
    }
    if (skip_wire_name(req, req_len, p, &next_p) != 0 || next_p + 10 > req_len) return false;
    p = next_p;
    uint16_t type = (uint16_t)((req[p] << 8) | req[p + 1]);
    size_t rdlen = (size_t)((req[p + 8] << 8) | req[p + 9]);
    p += 10;
    if (type != 6 || p + rdlen > req_len) return false;
    size_t rp = p;
    /* RDATA: MNAME RNAME SERIAL ... (RFC 1035 §3.3.13) */
    if (skip_wire_name(req, p + rdlen, rp, &next_p) != 0) return false;
    if (skip_wire_name(req, p + rdlen, next_p, &rp) != 0) return false;
    if (rp + 4 > p + rdlen) return false;
    *serial = ((uint32_t)req[rp] << 24) | ((uint32_t)req[rp + 1] << 16) | ((uint32_t)req[rp + 2] << 8) | req[rp + 3];
    return true;
}

bool dns_record_soa_serial(const dns_record_t *r, uint32_t *serial) {
    if (!r || r->type_code != 6) return false;
    if (r->generic_data) {
        size_t off = 0, next = 0;
        if (r->generic_len < 2 || skip_wire_name(r->generic_data, r->generic_len, 0, &next) != 0) return false;
        off = next;
        if (off >= r->generic_len || skip_wire_name(r->generic_data, r->generic_len, off, &next) != 0) return false;
        if (next + 4 > r->generic_len) return false;
        const uint8_t *s = r->generic_data + next;
        *serial = ((uint32_t)s[0] << 24) | ((uint32_t)s[1] << 16) | ((uint32_t)s[2] << 8) | s[3];
        return true;
    }
    if (r->is_cached) { *serial = r->cache.soa.serial; return true; }
    if (r->rdata_count < 3 || !r->rdata[2]) return false;
    *serial = (uint32_t)strtoul(r->rdata[2], NULL, 10);
    return true;
}
/* Compression pointers one name may follow (RFC 1035 §4.1.4).  A name of at most 255 octets has at most 127 labels and its root, so it
 * has no use for more pointers than that; a walk that needs more is in a loop (a loop through labels is ended earlier by the 255-octet
 * limit).  0.7: replaces a bitmap of the visited offsets that was cleared (up to 8 KiB) for every name, which made a walk of a question
 * section of many names cost QDCOUNT x the message size; a walk is now bounded by the name itself.  Stack only, nothing to clear. */
#define WIRE_NAME_MAX_POINTERS 128u

int skip_wire_name(const uint8_t *packet, size_t packet_len, size_t current_offset, size_t *next_offset) {
    if (!packet || current_offset >= packet_len) return -1;
    size_t p = current_offset; bool jumped = false; size_t jumped_offset = 0;
    unsigned hops = 0;
    size_t total_wire_len = 0;

    while (1) {
        if (p >= packet_len) return -1;
        uint8_t raw = packet[p];
        uint8_t label_type = raw & 0xC0;
        if (label_type == 0xC0) {
            if (p + 1 >= packet_len) return -1;
            uint16_t ptr = ((raw & 0x3F) << 8) | packet[p+1];
            if (ptr >= packet_len) return -1;
            if (!jumped) { jumped_offset = p + 2; jumped = true; }
            if (++hops > WIRE_NAME_MAX_POINTERS) return -1;   /* a pointer loop (WIRE_NAME_MAX_POINTERS) */
            p = ptr; continue;
        } else if (label_type == 0x00) {
            uint8_t len = raw;
            if (len > 63) return -1;
            total_wire_len += 1u + len;
            if (total_wire_len > 255) return -1;              /* RFC 1035 §3.1: 255 octets or less (also ends a loop through labels) */
            if (len == 0) { p++; break; }
            p += 1 + len;
        } else {
            return -1;
        }
    }
    *next_offset = jumped ? jumped_offset : p; return 0;
}

int expand_wire_name_to_buffer(const uint8_t *packet, size_t packet_len, size_t current_offset, size_t *next_offset,
                               char *buf, size_t buf_size) {
    if (!packet || current_offset >= packet_len || !buf || buf_size < 2) return -1;
    size_t p = current_offset, jumped_offset = 0; bool jumped = false;
    unsigned hops = 0;

    size_t written = 0;
    size_t total_wire_len = 0;
    while (1) {
        if (p >= packet_len) return -1;
        uint8_t raw = packet[p];
        uint8_t label_type = raw & 0xC0;
        uint8_t len;
        if (label_type == 0xC0) {
            if (p + 1 >= packet_len) return -1;
            uint16_t ptr = ((raw & 0x3F) << 8) | packet[p+1];
            if (ptr >= packet_len) return -1;
            if (!jumped) { jumped_offset = p + 2; jumped = true; }
            if (++hops > WIRE_NAME_MAX_POINTERS) return -1;   /* a pointer loop (WIRE_NAME_MAX_POINTERS) */
            p = ptr; continue;
        } else if (label_type == 0x00) {
            len = raw;
            if (len > 63) return -1;
        } else {
            return -1;
        }
        p++;
        total_wire_len += 1 + len;
        if (total_wire_len > 255) return -1;
        if (len == 0) {
            if (written == 0) buf[written++] = '.'; // ルート
            buf[written++] = '\0';
            break;
        }
        if (p + len > packet_len || written + 2 > buf_size) return -1;
        // ラベルの後に区切りの '.' を置く (前の文字で判定すると、'.' で終わるラベルの後に区切りが入らない)。
        // 255 オクテット以下の名前は正規形で DNS_NAME_TEXT_SIZE に必ず収まる。
        size_t n = dns_label_to_text(&packet[p], len, &buf[written], buf_size - written - 2);
        if (n == (size_t)-1) return -1;
        written += n;
        buf[written++] = '.';
        p += len;
    }
    *next_offset = jumped ? jumped_offset : p;
    return (int)written; /* NUL を含む長さ */
}

int expand_wire_name(const uint8_t *packet, size_t packet_len, size_t current_offset, size_t *next_offset, zone_arena_t *arena, char **name_out) {
    char buf[DNS_NAME_TEXT_SIZE];
    int written = expand_wire_name_to_buffer(packet, packet_len, current_offset, next_offset, buf, sizeof(buf));
    if (written < 0) return -1;
    char *dst = arena_alloc(arena, (size_t)written);
    if (!dst) return -1;
    memcpy(dst, buf, (size_t)written);
    if (name_out) *name_out = dst;
    return 0;
}

const char *get_type_str(uint16_t type, zone_arena_t *arena) {
    if (!arena) return NULL; /* review dns_wire.c [26]: not an assert (a NULL dereference under NDEBUG); callers already handle NULL (arena full) */
    char tmp[16];
    const char *n = format_type_name(type, tmp, sizeof(tmp));
    if (n != tmp) return n;
    char *buf = arena_alloc(arena, 16);
    if (buf) memcpy(buf, tmp, strlen(tmp) + 1);
    return buf;
}

/* RFC 4648 §7 base32hex, upper case, without padding (RFC 5155 §3.3). */
size_t dns_base32hex_encode(const uint8_t *data, size_t len, char *out, size_t out_cap) {
    size_t needed = (len * 8 + 4) / 5; /* characters without the NUL: the caller sees a cut-off when needed >= out_cap */
    if (!out || out_cap == 0) return needed;
    static const char alphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUV";
    size_t out_len = 0;
    uint32_t buffer = 0;
    int bits_left = 0;
    for (size_t i = 0; i < len; i++) {
        buffer = (buffer << 8) | data[i];
        bits_left += 8;
        while (bits_left >= 5) {
            if (out_len + 1 >= out_cap) { out[out_len] = '\0'; return needed; }
            out[out_len++] = alphabet[(buffer >> (bits_left - 5)) & 0x1F];
            bits_left -= 5;
        }
    }
    if (bits_left > 0 && out_len + 1 < out_cap) {
        out[out_len++] = alphabet[(buffer << (5 - bits_left)) & 0x1F];
    }
    out[out_len] = '\0';
    return needed;
}

/* ---------------------------------------------------------------------------
 * 転送・UPDATE で受け取った DNSSEC レコード (R-33)
 *
 * RDATA は generic_data にそのまま残し (応答はプライマリが送ったバイト列のまま)、DNSSEC の処理が読む
 * テキストのフィールドを、ゾーンファイルのパーサと同じ並びで rdata[] に追加する:
 *   RRSIG      型 / アルゴリズム / ラベル数 / 元の TTL / 失効 / 開始 (YYYYMMDDHHmmSS) / 鍵タグ / 署名者 / 署名 (base64)
 *   NSEC       次の名前 / 型...
 *   NSEC3      アルゴリズム / フラグ / 反復回数 / ソルト (hex、空なら "-") / 次のハッシュ (base32hex) / 型...
 *   NSEC3PARAM アルゴリズム / フラグ / 反復回数 / ソルト
 *   DNSKEY     フラグ / プロトコル / アルゴリズム / 公開鍵 (base64)
 *   DS         鍵タグ / アルゴリズム / ダイジェスト型 / ダイジェスト (hex)
 * 戻り値: 0 = 展開した、-1 = RDATA が壊れている、-2 = arena の確保に失敗。
 * ------------------------------------------------------------------------- */

/* RDATA 中の名前。RFC 4034 §3.1.7 / §4.1.1: Signer's Name と Next Domain Name は圧縮してはならない。
 * RDATA は応答にそのまま写すので (RFC 3597 §4 と同じ理由)、ポインタを含む名前は壊れた RDATA とする。 */
static int dnssec_rdata_name(const uint8_t *rd, size_t rdlen, size_t *pos, zone_arena_t *arena, char **out) {
    for (size_t p = *pos;;) {
        if (p >= rdlen) return -1;
        uint8_t len = rd[p];
        if (len & 0xC0) return -1;
        p += 1 + (size_t)len;
        if (len == 0) break;
    }
    char buf[DNS_NAME_TEXT_SIZE];
    size_t next;
    int written = expand_wire_name_to_buffer(rd, rdlen, *pos, &next, buf, sizeof(buf));
    if (written < 0) return -1;
    char *dst = arena_alloc(arena, (size_t)written);
    if (!dst) return -2;
    memcpy(dst, buf, (size_t)written);
    *out = dst;
    *pos = next;
    return 0;
}

static int dnssec_rdata_push(dns_record_t *rec, char *field) {
    if (!field) return -2;
    rec->rdata[rec->rdata_count++] = field;
    return 0;
}

static char *dnssec_rdata_uint(zone_arena_t *arena, uint32_t v) {
    char *s = arena_alloc(arena, 11);
    if (s) snprintf(s, 11, "%u", v);
    return s;
}

/* RFC 4034 §3.2: 時刻は UTC の YYYYMMDDHHmmSS。dns_dnssec_time_from_text() の逆 (days-to-civil, H. Hinnant)。
 * gmtime() は使わない: Backend は capability mode で動き、gmtime() は UTC のゾーン情報ファイルを開くことがある。 */
static char *dnssec_rdata_time(zone_arena_t *arena, uint32_t t) {
    uint64_t z = (uint64_t)t / 86400 + 719468;
    uint32_t secs = t % 86400;
    uint64_t era = z / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    uint64_t y = yoe + era * 400;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    unsigned mp = (5 * doy + 2) / 153;
    unsigned d = doy - (153 * mp + 2) / 5 + 1;
    unsigned m = mp < 10 ? mp + 3 : mp - 9;
    if (m <= 2) y++;
    char *s = arena_alloc(arena, 15);
    /* the %100 and %10000 hold for every uint32_t time (year <= 2106); they let the compiler see the 14-digit bound */
    if (s) snprintf(s, 15, "%04u%02u%02u%02u%02u%02u", (unsigned)(y % 10000), m % 100, d % 100,
                    secs / 3600, (secs / 60) % 60, secs % 60);
    return s;
}

static char *dnssec_rdata_hex(zone_arena_t *arena, const uint8_t *d, size_t n) {
    static const char digits[] = "0123456789ABCDEF";
    char *s = arena_alloc(arena, n * 2 + 1);
    if (!s) return NULL;
    for (size_t i = 0; i < n; i++) {
        s[2 * i] = digits[d[i] >> 4];
        s[2 * i + 1] = digits[d[i] & 0x0F];
    }
    s[n * 2] = '\0';
    return s;
}

static char *dnssec_rdata_b64(zone_arena_t *arena, const uint8_t *d, size_t n) {
    char *s = arena_alloc(arena, 4 * ((n + 2) / 3) + 1);
    if (!s) return NULL;
    if (n == 0) s[0] = '\0';
    else EVP_EncodeBlock((unsigned char *)s, d, (int)n);
    return s;
}

/* RFC 4034 §4.1.2 / RFC 5155 §3.2.1: ウィンドウ番号は昇順、ビットマップ長は 1〜32。ビットマップは空でもよい
 * (RFC 6840 §6.4: Empty Non-Terminal の NSEC3)。疑似型のビットは読むときに無視する (RFC 4034 §4.1.2)。
 * 型 0 はデータの型にならない (RFC 6895 §3.1) ので同様に省く (テキストの符号化 encode_type_bitmap() も 0 を捨てる)。
 * テキストの型一覧を読む処理は無いので、rdata[] に入りきらない分は省いて警告する。 */
static int dnssec_rdata_bitmap(const uint8_t *rd, size_t rdlen, size_t pos, zone_arena_t *arena, dns_record_t *rec) {
    int last_window = -1;
    bool truncated = false;
    while (pos < rdlen) {
        if (pos + 2 > rdlen) return -1;
        uint8_t win = rd[pos], blen = rd[pos + 1];
        pos += 2;
        if ((int)win <= last_window || blen < 1 || blen > 32 || pos + blen > rdlen) return -1;
        last_window = win;
        for (unsigned i = 0; i < blen; i++) {
            for (unsigned b = 0; b < 8; b++) {
                if (!(rd[pos + i] & (0x80 >> b))) continue;
                uint16_t t = (uint16_t)(win * 256 + i * 8 + b);
                if (t == 0 || t == 41 || (t >= 249 && t <= 255)) continue; // 0, OPT, TKEY..ANY
                if (rec->rdata_count >= MAX_RDATA) { truncated = true; continue; }
                char tmp[16];
                const char *n = format_type_name(t, tmp, sizeof(tmp));
                char *field = (char *)n;
                if (n == tmp) {
                    field = arena_alloc(arena, strlen(tmp) + 1);
                    if (!field) return -2;
                    memcpy(field, tmp, strlen(tmp) + 1);
                }
                rec->rdata[rec->rdata_count++] = field;
            }
        }
        pos += blen;
    }
    if (truncated)
        syslog(LOG_WARNING, "RR from wire: %s %s: type bitmap has more types than the text form holds (%d); wire RDATA kept",
               rec->name ? rec->name : "?", rec->type_code == 47 ? "NSEC" : "NSEC3", MAX_RDATA);
    return 0;
}

static int decode_dnssec_rdata(const uint8_t *rd, size_t rdlen, zone_arena_t *arena, dns_record_t *rec) {
    size_t pos = 0;
    int rc;
    switch (rec->type_code) {
    case 46: { // RRSIG (RFC 4034 §3.1)
        if (rdlen < 18) return -1;
        char tmp[16];
        const char *tn = format_type_name((uint16_t)((rd[0] << 8) | rd[1]), tmp, sizeof(tmp));
        char *covered = (char *)tn;
        if (tn == tmp) {
            covered = arena_alloc(arena, strlen(tmp) + 1);
            if (covered) memcpy(covered, tmp, strlen(tmp) + 1);
        }
        uint32_t orig_ttl = ((uint32_t)rd[4] << 24) | ((uint32_t)rd[5] << 16) | ((uint32_t)rd[6] << 8) | rd[7];
        uint32_t sig_exp = ((uint32_t)rd[8] << 24) | ((uint32_t)rd[9] << 16) | ((uint32_t)rd[10] << 8) | rd[11];
        uint32_t sig_inc = ((uint32_t)rd[12] << 24) | ((uint32_t)rd[13] << 16) | ((uint32_t)rd[14] << 8) | rd[15];
        if ((rc = dnssec_rdata_push(rec, covered)) != 0 ||
            (rc = dnssec_rdata_push(rec, dnssec_rdata_uint(arena, rd[2]))) != 0 ||
            (rc = dnssec_rdata_push(rec, dnssec_rdata_uint(arena, rd[3]))) != 0 ||
            (rc = dnssec_rdata_push(rec, dnssec_rdata_uint(arena, orig_ttl))) != 0 ||
            (rc = dnssec_rdata_push(rec, dnssec_rdata_time(arena, sig_exp))) != 0 ||
            (rc = dnssec_rdata_push(rec, dnssec_rdata_time(arena, sig_inc))) != 0 ||
            (rc = dnssec_rdata_push(rec, dnssec_rdata_uint(arena, (uint32_t)((rd[16] << 8) | rd[17])))) != 0)
            return rc;
        pos = 18;
        char *signer;
        if ((rc = dnssec_rdata_name(rd, rdlen, &pos, arena, &signer)) != 0) return rc;
        rec->rdata[rec->rdata_count++] = signer;
        return dnssec_rdata_push(rec, dnssec_rdata_b64(arena, rd + pos, rdlen - pos));
    }
    case 47: { // NSEC (RFC 4034 §4.1)
        char *next;
        if ((rc = dnssec_rdata_name(rd, rdlen, &pos, arena, &next)) != 0) return rc;
        rec->rdata[rec->rdata_count++] = next;
        return dnssec_rdata_bitmap(rd, rdlen, pos, arena, rec);
    }
    case 50:   // NSEC3 (RFC 5155 §3.2)
    case 51: { // NSEC3PARAM (RFC 5155 §4.2)
        if (rdlen < 5) return -1;
        size_t salt_len = rd[4];
        pos = 5 + salt_len;
        if (pos > rdlen || (rec->type_code == 51 && pos != rdlen)) return -1;
        if ((rc = dnssec_rdata_push(rec, dnssec_rdata_uint(arena, rd[0]))) != 0 ||
            (rc = dnssec_rdata_push(rec, dnssec_rdata_uint(arena, rd[1]))) != 0 ||
            (rc = dnssec_rdata_push(rec, dnssec_rdata_uint(arena, (uint32_t)((rd[2] << 8) | rd[3])))) != 0 ||
            (rc = dnssec_rdata_push(rec, salt_len ? dnssec_rdata_hex(arena, rd + 5, salt_len) : "-")) != 0)
            return rc;
        if (rec->type_code == 51) return 0;
        /* RFC 5155 §3.2: Next Hashed Owner Name は Hash Length オクテット。長さ 0 のハッシュは順序を作れない。 */
        if (pos >= rdlen || rd[pos] == 0 || pos + 1 + rd[pos] > rdlen) return -1;
        size_t hash_len = rd[pos++];
        char *hash = arena_alloc(arena, hash_len * 8 / 5 + 2);
        if (!hash) return -2;
        dns_base32hex_encode(rd + pos, hash_len, hash, hash_len * 8 / 5 + 2);
        rec->rdata[rec->rdata_count++] = hash;
        return dnssec_rdata_bitmap(rd, rdlen, pos + hash_len, arena, rec);
    }
    case 48: // DNSKEY (RFC 4034 §2.1)
    case 43: // DS (RFC 4034 §5.1)
        if (rdlen < 4) return -1;
        if ((rc = dnssec_rdata_push(rec, dnssec_rdata_uint(arena, (uint32_t)((rd[0] << 8) | rd[1])))) != 0 ||
            (rc = dnssec_rdata_push(rec, dnssec_rdata_uint(arena, rd[2]))) != 0 ||
            (rc = dnssec_rdata_push(rec, dnssec_rdata_uint(arena, rd[3]))) != 0)
            return rc;
        return dnssec_rdata_push(rec, rec->type_code == 48 ? dnssec_rdata_b64(arena, rd + 4, rdlen - 4)
                                                           : dnssec_rdata_hex(arena, rd + 4, rdlen - 4));
    default:
        return 0;
    }
}

/* The names of the RDATA of rd[0..len) that the decoder below keeps as RDATA octets (generic_data), whose compression pointers are therefore not
 * expanded by it: where the first one starts (*off) and how many follow (*n; *to_end: names up to the end of the RDATA).  0 when the type has none
 * there, or when its fixed fields do not lead to one (the structure check then says why the RDATA is wrong).  SIG and NXT are decompressed by the
 * decoder itself; the types it reads into text fields (NS, SOA, MX, SRV, KX, DNAME, ...) through expand_wire_name(). */
static int rdata_msg_names(uint16_t type, const uint8_t *rd, size_t len, size_t *off, unsigned *n, bool *to_end) {
    *n = 1;
    *to_end = false;
    switch (type) {
    case 46: *off = 18; return len > 18;                                    /* RRSIG: Signer's Name (RFC 4034 3.1.7) */
    case 47: *off = 0; return len > 0;                                      /* NSEC: Next Domain Name (RFC 4034 4.1.1) */
    case 45: *off = 3; return len > 3 && rd[1] == 3;                        /* IPSECKEY: a gateway of type 3 (RFC 4025 2.5) */
    case 260: *off = 2; return len > 2 && (rd[1] & 0x7F) == 3;              /* AMTRELAY: a relay of type 3 (RFC 8777 4.2.4) */
    case 55: {                                                              /* HIP: the rendezvous servers (RFC 8005 5) */
        if (len < 4) return 0;
        *off = 4 + (size_t)rd[0] + (size_t)((rd[2] << 8) | rd[3]);
        *to_end = true;
        return *off < len;
    }
    case 58: *off = 0; *n = 2; return len > 0;                              /* TALINK: previous, next */
    case 64: case 65: *off = 2; return len > 2;                             /* SVCB, HTTPS: TargetName (RFC 9460 2.2) */
    case 66: *off = 5; return len > 5;                                      /* DSYNC: Target (RFC 9859 2.1) */
    case 35: case 38: {                                                     /* NAPTR (kept as octets when a string has a NUL), A6 */
        const dns_rdata_name_layout_t *row = dns_rdata_name_row(type);
        size_t o = row ? dns_rdata_names_off(row, rd, len) : (size_t)-1;
        if (o == (size_t)-1 || o >= len) return 0;
        *off = o;
        return 1;
    }
    default:
        return 0;
    }
}

/* One name of a message at off, its labels before the first pointer below lim, written out (no pointer) to out[0..cap); the rules of
 * expand_wire_name_to_buffer(): a pointer inside the message, at most WIRE_NAME_MAX_POINTERS of them, labels of 0-63 octets, 255 octets in all.
 * The length written, or -1.  *next is the offset after the name in the RDATA. */
static long rdata_name_copy(const uint8_t *msg, size_t msg_len, size_t off, size_t lim, uint8_t *out, size_t cap, size_t *next) {
    size_t p = off, w = 0;
    unsigned hops = 0;
    bool jumped = false;
    for (;;) {
        const size_t end = jumped ? msg_len : lim;
        if (p >= end) return -1;
        const uint8_t l = msg[p];
        if ((l & 0xC0) == 0xC0) {
            if (p + 1 >= end) return -1;
            const size_t ptr = ((size_t)(l & 0x3F) << 8) | msg[p + 1];
            if (ptr >= msg_len || ++hops > WIRE_NAME_MAX_POINTERS) return -1;
            if (!jumped) *next = p + 2;
            jumped = true;
            p = ptr;
            continue;
        }
        if (l > 63 || end - p < 1 + (size_t)l || w + 1 + (size_t)l > 255 || w + 1 + (size_t)l > cap) return -1;
        memcpy(out + w, msg + p, 1 + (size_t)l);
        w += 1 + (size_t)l;
        p += 1 + (size_t)l;
        if (l == 0) {
            if (!jumped) *next = p;
            return (long)w;
        }
    }
}

const uint8_t *dns_rdata_message_form(uint16_t type, const uint8_t *msg, size_t msg_len, size_t rdoff, size_t rdlen, zone_arena_t *arena, size_t *out_len) {
    const uint8_t *rd = msg + rdoff;
    *out_len = rdlen;
    size_t off;
    unsigned n;
    bool to_end;
    if (!rdata_msg_names(type, rd, rdlen, &off, &n, &to_end)) return rd;
    /* the common case: the names are written out (every sender does it, RFC 3597 4, RFC 4034 3.1.7 / 4.1.1): the RDATA as it is, no copy */
    bool ptr = false;
    size_t p = off;
    for (unsigned k = 0; !ptr && (to_end ? p < rdlen : k < n); k++) {
        for (;;) {
            if (p >= rdlen) return rd;                          /* (a name that does not end: the structure check refuses it) */
            const uint8_t l = rd[p];
            if ((l & 0xC0) == 0xC0) { ptr = true; break; }
            if (l > 63) return rd;
            p += 1 + (size_t)l;
            if (l == 0) break;
        }
    }
    if (!ptr) return rd;
    /* two passes: the length, then the copy (the arena holds it as long as the zone that is built) */
    uint8_t tmp[255];
    size_t total = off;
    p = off;
    for (unsigned k = 0; to_end ? p < rdlen : k < n; k++) {
        size_t next = 0;
        long w = rdata_name_copy(msg, msg_len, rdoff + p, rdoff + rdlen, tmp, sizeof(tmp), &next);
        if (w < 0) return NULL;
        total += (size_t)w;
        p = next - rdoff;
    }
    const size_t tail = rdlen - p;
    total += tail;
    if (total > 65535) return NULL;                             /* BIND: more than DNS_RDATA_MAXLENGTH is FORMERR */
    uint8_t *out = arena_alloc(arena, total);
    if (!out) return NULL;
    memcpy(out, rd, off);
    size_t w = off;
    p = off;
    for (unsigned k = 0; to_end ? p < rdlen : k < n; k++) {
        size_t next = 0;
        long l = rdata_name_copy(msg, msg_len, rdoff + p, rdoff + rdlen, out + w, total - w, &next);
        if (l < 0) return NULL;
        w += (size_t)l;
        p = next - rdoff;
    }
    memcpy(out + w, rd + p, tail);
    *out_len = total;
    return out;
}

static int parse_resource_record_scratch(const uint8_t *packet, size_t packet_len, size_t *offset, zone_arena_t *arena, dns_record_t *rec, uint16_t *type_out, bool message) {
    char *name; if (expand_wire_name(packet, packet_len, *offset, offset, arena, &name) != 0) { syslog(LOG_ERR, "RR from wire: expand_wire_name failed for owner name"); return -1; }
    rec->name = name; if (*offset + 10 > packet_len) { syslog(LOG_ERR, "RR from wire: packet too short for header"); return -1; }
    uint16_t type = (packet[*offset] << 8) | packet[*offset + 1];
    uint16_t class_val = (packet[*offset + 2] << 8) | packet[*offset + 3];
    uint32_t ttl = ((uint32_t)packet[*offset + 4] << 24) | ((uint32_t)packet[*offset + 5] << 16) | ((uint32_t)packet[*offset + 6] << 8) | packet[*offset + 7];
    uint16_t rdlen = (packet[*offset + 8] << 8) | packet[*offset + 9]; *offset += 10;
    if (*offset + rdlen > packet_len) { syslog(LOG_ERR, "RR from wire: rdlen %u goes out of bounds (len=%zu)", rdlen, packet_len); return -1; }
    if (message) {
        /* RFC 3597 4: a receiver decompresses; BIND 9.20 dns_message_parse() decompresses every name of the RDATA of a message
         * (DNS_DECOMPRESS_ALWAYS), also those the sender MUST NOT compress (RRSIG signer, RFC 4034 3.1.7; NSEC next name, 4.1.1; SVCB, HIP, ...).
         * Such RDATA is read again as a record of its own with the names written out, so that what is kept holds no pointer. */
        size_t ml;
        const uint8_t *mrd = dns_rdata_message_form(type, packet, packet_len, *offset, rdlen, arena, &ml);
        if (!mrd) { syslog(LOG_ERR, "RR from wire: type %u: a compressed name in the RDATA cannot be read", (unsigned)type); return -1; }
        if (mrd != packet + *offset) {
            uint8_t wn[256];
            long wl = write_uncompressed_name(wn, 0, sizeof(wn), rec->name);
            uint8_t *one = wl > 0 ? arena_alloc(arena, (size_t)wl + 10 + ml) : NULL;
            if (!one) return -1;
            memcpy(one, wn, (size_t)wl);
            memcpy(one + wl, packet + *offset - 10, 8);              /* TYPE, CLASS, TTL */
            one[wl + 8] = (uint8_t)(ml >> 8);
            one[wl + 9] = (uint8_t)ml;
            memcpy(one + wl + 10, mrd, ml);
            size_t oo = 0;
            int rc = parse_resource_record_scratch(one, (size_t)wl + 10 + ml, &oo, arena, rec, type_out, false);
            if (rc == 0) *offset += rdlen;
            return rc;
        }
    }
    {   /* The structure of the RDATA of a known type (dns_rdata_structure_check(): the fixed sizes, the digest and hash sizes
         * of the known DS / SSHFP / TLSA / ZONEMD types, the CAA tag, the <character-string> counts, ...): RDATA that is not
         * that type's RDATA, written as "\#", is text the zone parser refuses (RFC 3597 5, dns_generic_rdata_check()), and
         * BIND refuses it on the wire as well (FORMERR).  Class 65302 records have their own type codes (65xxx). */
        const char *sw = NULL;
        if (dns_rdata_structure_check(type, &packet[*offset], rdlen, &sw) != DNS_RDF_OK) {
            syslog(LOG_ERR, "RR from wire: type %u, %u octets: %s", (unsigned)type, rdlen, sw);
            return -1;
        }
        /* the owner of an NSEC3 is a base32hex hash (RFC 5155 3): BIND 9.20 refuses another one in a message (getsection(): FORMERR) and in a zone
         * (checkowner_nsec3(), "bad owner name") */
        if (type == 50 && !dns_nsec3_owner_text_ok(rec->name)) {
            syslog(LOG_ERR, "RR from wire: NSEC3 owner %s is not a base32hex hash (RFC 5155 3)", rec->name);
            return -1;
        }
    }

    *type_out = type; rec->type_code = type;
    rec->class_str = (class_val == DNS_CLASS_KARIDNS_EXT) ? "KARIDNS" : (char *)dns_class_literal(class_val);
    rec->type = (char *)get_type_str(type, arena);
    if (ttl > 0x7FFFFFFF) ttl = 0x7FFFFFFF; // RFC 8767 §4: 送るときと同じ値で持つ (O-14)
    rec->ttl_value = ttl;
    rec->class_val = class_val;
    char *ttl_buf = arena_alloc(arena, 16); if (!ttl_buf) return -1; snprintf(ttl_buf, 16, "%u", ttl); rec->ttl = ttl_buf;
    rec->rdata_count = 0;
    rec->generic_data = NULL;
    rec->generic_len = 0;
    rec->tinydns_loc[0] = 0;
    rec->tinydns_loc[1] = 0;
    rec->tinydns_ttd = 0;
    rec->tinydns_ttl_countdown = false;
    rec->bind_location_tag = NULL;
    rec->ecs_subnet_tag = NULL;
    rec->next_record = -1;
    rec->is_cached = false;

    if (type == 6) {
        size_t rdata_p = *offset; char *mname, *rname;
        if (expand_wire_name(packet, packet_len, rdata_p, &rdata_p, arena, &mname) != 0) { syslog(LOG_ERR, "RR from wire: SOA mname expand failed"); return -1; }
        if (rdata_p > *offset + rdlen) { syslog(LOG_ERR, "RR from wire: SOA mname exceeds rdlen"); return -1; }
        if (expand_wire_name(packet, packet_len, rdata_p, &rdata_p, arena, &rname) != 0) { syslog(LOG_ERR, "RR from wire: SOA rname expand failed"); return -1; }
        if (rdata_p > *offset + rdlen) { syslog(LOG_ERR, "RR from wire: SOA rname exceeds rdlen"); return -1; }
        rec->rdata[0] = mname; rec->rdata[1] = rname; rec->rdata_count = 2;
        for (int j = 0; j < 5; j++) {
            if (rdata_p + 4 > *offset + rdlen) { syslog(LOG_ERR, "RR from wire: SOA numbers out of bounds"); return -1; }
            uint32_t val = ((uint32_t)packet[rdata_p] << 24) | ((uint32_t)packet[rdata_p+1] << 16) | ((uint32_t)packet[rdata_p+2] << 8) | packet[rdata_p+3];
            char *val_buf = arena_alloc(arena, 16); if (!val_buf) return -1; snprintf(val_buf, 16, "%u", val); rec->rdata[rec->rdata_count++] = val_buf; rdata_p += 4;
        }
        if (rdata_p != *offset + rdlen) { syslog(LOG_ERR, "RR from wire: SOA has data after the numbers"); return -1; }
    } else if (type == 1) {
        if (rdlen != 4) { syslog(LOG_ERR, "RR from wire: A record rdlen != 4"); return -1; }
        char *ip_buf = arena_alloc(arena, 16); if (!ip_buf) return -1;
        snprintf(ip_buf, 16, "%d.%d.%d.%d", packet[*offset], packet[*offset+1], packet[*offset+2], packet[*offset+3]);
        rec->rdata[0] = ip_buf; rec->rdata_count = 1;
    } else if (type == 2 || type == 3 || type == 4 || type == 5 || type == 7 ||
               type == 8 || type == 9 || type == 12 || type == 23 || type == 39) {
        // NS, MD, MF, CNAME, MB, MG, MR, PTR, NSAP-PTR, DNAME
        size_t rdata_p = *offset; char *target;
        if (expand_wire_name(packet, packet_len, rdata_p, &rdata_p, arena, &target) != 0) { syslog(LOG_ERR, "RR from wire: NAME expand failed"); return -1; }
        if (rdata_p != *offset + rdlen) { syslog(LOG_ERR, "RR from wire: NAME does not fill the rdlen"); return -1; }
        rec->rdata[0] = target; rec->rdata_count = 1;
    } else if (type == 14 || type == 17) {
        // MINFO, RP: 2 domain names
        size_t rdata_p = *offset; char *name1, *name2;
        if (expand_wire_name(packet, packet_len, rdata_p, &rdata_p, arena, &name1) != 0) return -1;
        if (rdata_p > *offset + rdlen) return -1;
        if (expand_wire_name(packet, packet_len, rdata_p, &rdata_p, arena, &name2) != 0) return -1;
        if (rdata_p != *offset + rdlen) return -1;
        rec->rdata[0] = name1; rec->rdata[1] = name2; rec->rdata_count = 2;
    } else if (type == 18 || type == 21 || type == 36 || type == 107) {
        // AFSDB, RT, KX, LP: uint16 pref + domain name
        if (rdlen < 3) return -1;
        size_t rdata_p = *offset; char *target;
        uint16_t pref = (packet[rdata_p] << 8) | packet[rdata_p+1];
        rdata_p += 2;
        if (expand_wire_name(packet, packet_len, rdata_p, &rdata_p, arena, &target) != 0) return -1;
        if (rdata_p != *offset + rdlen) return -1;
        char *pref_buf = arena_alloc(arena, 16); if (!pref_buf) return -1;
        snprintf(pref_buf, 16, "%u", pref);
        rec->rdata[0] = pref_buf; rec->rdata[1] = target; rec->rdata_count = 2;
    } else if (type == 26) {
        // PX: uint16 pref + 2 domain names
        if (rdlen < 4) return -1;
        size_t rdata_p = *offset; char *map822, *mapx400;
        uint16_t pref = (packet[rdata_p] << 8) | packet[rdata_p+1];
        rdata_p += 2;
        if (expand_wire_name(packet, packet_len, rdata_p, &rdata_p, arena, &map822) != 0) return -1;
        if (rdata_p > *offset + rdlen) return -1;
        if (expand_wire_name(packet, packet_len, rdata_p, &rdata_p, arena, &mapx400) != 0) return -1;
        if (rdata_p != *offset + rdlen) return -1;
        char *pref_buf = arena_alloc(arena, 16); if (!pref_buf) return -1;
        snprintf(pref_buf, 16, "%u", pref);
        rec->rdata[0] = pref_buf; rec->rdata[1] = map822; rec->rdata[2] = mapx400; rec->rdata_count = 3;
    } else if (type == 33) {
        // SRV: uint16 prio, uint16 weight, uint16 port + domain name
        if (rdlen < 7) return -1;
        size_t rdata_p = *offset; char *target;
        uint16_t prio = (packet[rdata_p] << 8) | packet[rdata_p+1];
        uint16_t weight = (packet[rdata_p+2] << 8) | packet[rdata_p+3];
        uint16_t port = (packet[rdata_p+4] << 8) | packet[rdata_p+5];
        rdata_p += 6;
        if (expand_wire_name(packet, packet_len, rdata_p, &rdata_p, arena, &target) != 0) return -1;
        if (rdata_p != *offset + rdlen) return -1;
        char *prio_buf = arena_alloc(arena, 16);
        char *weight_buf = arena_alloc(arena, 16);
        char *port_buf = arena_alloc(arena, 16);
        if (!prio_buf || !weight_buf || !port_buf) return -1;
        snprintf(prio_buf, 16, "%u", prio);
        snprintf(weight_buf, 16, "%u", weight);
        snprintf(port_buf, 16, "%u", port);
        rec->rdata[0] = prio_buf; rec->rdata[1] = weight_buf; rec->rdata[2] = port_buf; rec->rdata[3] = target; rec->rdata_count = 4;
    } else if (type == 35) {
        // NAPTR: order, pref, flags, services, regexp, replacement (domain name)
        if (rdlen < 7) return -1;
        size_t rdata_p = *offset;
        uint16_t order = (packet[rdata_p] << 8) | packet[rdata_p+1];
        uint16_t pref = (packet[rdata_p+2] << 8) | packet[rdata_p+3];
        rdata_p += 4;
        char *cstrs[3];
        bool has_nul = false;
        for (int k = 0; k < 3; k++) {
            if (rdata_p >= *offset + rdlen) return -1;
            uint8_t slen = packet[rdata_p++];
            if (rdata_p + slen > *offset + rdlen) return -1;
            if (slen && memchr(&packet[rdata_p], 0, slen)) has_nul = true;
            char *s = arena_alloc(arena, slen + 1); if (!s) return -1;
            memcpy(s, &packet[rdata_p], slen); s[slen] = '\0';
            cstrs[k] = s;
            rdata_p += slen;
        }
        size_t repl_start = rdata_p;
        char *replacement;
        if (expand_wire_name(packet, packet_len, rdata_p, &rdata_p, arena, &replacement) != 0) return -1;
        if (rdata_p != *offset + rdlen) return -1;
        char *order_buf = arena_alloc(arena, 16);
        char *pref_buf = arena_alloc(arena, 16);
        if (!order_buf || !pref_buf) return -1;
        snprintf(order_buf, 16, "%u", order);
        snprintf(pref_buf, 16, "%u", pref);
        rec->rdata[0] = order_buf; rec->rdata[1] = pref_buf;
        rec->rdata[2] = cstrs[0]; rec->rdata[3] = cstrs[1]; rec->rdata[4] = cstrs[2];
        rec->rdata[5] = replacement;
        rec->rdata_count = 6;
        if (has_nul) {
            /* D16-1: a NUL in flags / services / regexp (RFC 3403 4.1, character-strings) cannot live in the text
             * fields; keep the RDATA octets.  They are copied as they are, so the replacement name must be written
             * out in full (RFC 3597 4: no compression in the RDATA of this type) and end the RDATA. */
            size_t q = repl_start, end = *offset + rdlen;
            for (;;) {
                if (q >= end) return -1;
                uint8_t l = packet[q++];
                if (l == 0) break;
                if (l > 63 || end - q < l) return -1;
                q += l;
            }
            if (q != end) return -1;
            uint8_t *blob = (uint8_t *)arena_alloc(arena, rdlen);
            if (!blob) return -1;
            memcpy(blob, &packet[*offset], rdlen);
            rec->generic_data = blob;
            rec->generic_len = rdlen;
            rec->rdata_count = 0;
        }
    } else if (type == 15) {
        if (rdlen < 3) return -1;
        size_t rdata_p = *offset; char *target;
        uint16_t pref = (packet[rdata_p] << 8) | packet[rdata_p+1];
        rdata_p += 2;
        if (expand_wire_name(packet, packet_len, rdata_p, &rdata_p, arena, &target) != 0) return -1;
        if (rdata_p != *offset + rdlen) return -1;
        char *pref_buf = arena_alloc(arena, 16); if (!pref_buf) return -1;
        snprintf(pref_buf, 16, "%u", pref);
        rec->rdata[0] = pref_buf; rec->rdata[1] = target; rec->rdata_count = 2;
    } else if (type == 16) {
        size_t rdata_p = *offset;
        bool has_nul = false, too_many = false;
        while (rdata_p < *offset + rdlen) {
            uint8_t len = packet[rdata_p++];
            if (rdata_p + len > *offset + rdlen) return -1;
            if (len && memchr(&packet[rdata_p], 0, len)) has_nul = true;
            /* I5: more character-strings than the text fields hold is well-formed RDATA (RFC 1035 3.3.14 sets no
             * count); the RR is kept in its wire form below, like one with a NUL */
            if (rec->rdata_count >= MAX_RDATA) { too_many = true; rdata_p += len; continue; }
            char *txt = arena_alloc(arena, len + 1); if (!txt) return -1;
            memcpy(txt, &packet[rdata_p], len); txt[len] = '\0';
            rec->rdata[rec->rdata_count++] = txt;
            rdata_p += len;
        }
        /* D16-1, RFC 1035 3.3.14: a character-string may hold any octet, NUL included, but the text fields are C
         * strings.  Such an RR is kept as the RDATA octets (the form of an unknown type, RFC 3597 5) instead of
         * fields that would stop at the NUL. */
        if ((has_nul || too_many) && rdlen > 0) {
            uint8_t *blob = (uint8_t *)arena_alloc(arena, rdlen);
            if (!blob) return -1;
            memcpy(blob, &packet[*offset], rdlen);
            rec->generic_data = blob;
            rec->generic_len = rdlen;
            rec->rdata_count = 0;
        }
    } else if (type == 28) {
        if (rdlen != 16) return -1;
        char *ip6_buf = arena_alloc(arena, INET6_ADDRSTRLEN); if (!ip6_buf) return -1;
        inet_ntop(AF_INET6, &packet[*offset], ip6_buf, INET6_ADDRSTRLEN);
        rec->rdata[0] = ip6_buf; rec->rdata_count = 1;
    } else if (type == 24 || type == 30) {
        /* SIG (RFC 2535 4.1: 18 octets, the Signer's Name, the signature) and NXT (RFC 2535 5.2: the Next Domain Name, the type bit
         * map).  RFC 3597 4: a receiver SHOULD decompress the names in the RDATA of these types.  The RDATA is kept as octets with
         * the name written out in full (case kept), so that it can be served, transferred and written as "\#" without the
         * message it pointed into. */
        size_t skip = type == 24 ? 18 : 0;
        if (rdlen < skip + 1) { syslog(LOG_ERR, "RR from wire: %s RDATA is shorter than its fixed fields", type == 24 ? "SIG" : "NXT"); return -1; }
        char nm[DNS_NAME_TEXT_SIZE];
        size_t nend = 0;
        if (expand_wire_name_to_buffer(packet, packet_len, *offset + skip, &nend, nm, sizeof(nm)) < 0 || nend > *offset + rdlen) {
            syslog(LOG_ERR, "RR from wire: the name in the %s RDATA does not end inside it", type == 24 ? "SIG" : "NXT");
            return -1;
        }
        uint8_t wn[256];
        long wl = write_uncompressed_name(wn, 0, sizeof(wn), nm);
        size_t rest = *offset + rdlen - nend;
        if (wl <= 0 || skip + (size_t)wl + rest > 65535) return -1;
        size_t nl = skip + (size_t)wl + rest;
        uint8_t *blob = (uint8_t *)arena_alloc(arena, nl);
        if (!blob) return -1;
        memcpy(blob, &packet[*offset], skip);
        memcpy(blob + skip, wn, (size_t)wl);
        if (rest) memcpy(blob + skip + (size_t)wl, &packet[nend], rest);
        rec->generic_data = blob;
        rec->generic_len = (uint16_t)nl;
        rec->rdata_count = 0;
    } else {
        uint8_t *blob = NULL;
        if (rdlen > 0) {
            blob = (uint8_t *)arena_alloc(arena, rdlen);
            if (!blob) return -1;
            memcpy(blob, &packet[*offset], rdlen);
        }
        /* RFC 3597 §5: zero-length RDATA is legal.  It is an empty blob, not "no blob": generic_data == NULL means
         * "written from the text fields", and an RR with neither could not be written (it was dropped as unencodable) */
        rec->generic_data = blob ? blob : (uint8_t *)"";
        rec->generic_len = rdlen;
        rec->rdata_count = 0;
        // R-33: DNSSEC の型はテキストのフィールドも持たせる (RDATA は blob のまま応答に使う)
        int rc = decode_dnssec_rdata(&packet[*offset], rdlen, arena, rec);
        if (rc == -2) return -1;
        if (rc != 0) {
            /* RDATA of RRSIG, NSEC, NSEC3, NSEC3PARAM, DNSKEY, CDNSKEY or DS that does not have the RFC 4034 / RFC 5155
             * layout (fixed fields, Hash Length, type bit maps): refused, as BIND does (it was kept as opaque octets, and
             * its "\#" text was then refused by the zone parser) */
            rec->rdata_count = 0;
            syslog(LOG_ERR, "RR from wire: %s %s: malformed RDATA (%u octets)", rec->name, rec->type ? rec->type : "?", rdlen);
            return -1;
        }
    }
    dns_record_preparse_cache(arena, rec);
    *offset += rdlen; return 0;
}

/* S5: rdata[] は MAX_RDATA 個のスタック上の配列に組み立て、成功したら rdata_count 個ぶんだけ arena に写す
 * (呼び出し側は rec をスタックなどに置いてよい。失敗時は rdata = NULL, rdata_count = 0)。 */
static int parse_rr(const uint8_t *packet, size_t packet_len, size_t *offset, zone_arena_t *arena, dns_record_t *rec, uint16_t *type_out, bool message) {
    char *scratch[MAX_RDATA];
    rec->rdata = scratch;
    rec->rdata_count = 0;
    int rc = parse_resource_record_scratch(packet, packet_len, offset, arena, rec, type_out, message);
    char **keep = NULL;
    if (rc == 0 && rec->rdata_count > 0) {
        keep = arena_alloc(arena, (size_t)rec->rdata_count * sizeof(char *));
        if (keep) memcpy(keep, scratch, (size_t)rec->rdata_count * sizeof(char *));
        else rc = -1;
    }
    rec->rdata = keep;
    if (rc != 0) rec->rdata_count = 0;
    return rc;
}

int parse_resource_record(const uint8_t *packet, size_t packet_len, size_t *offset, zone_arena_t *arena, dns_record_t *rec, uint16_t *type_out) {
    return parse_rr(packet, packet_len, offset, arena, rec, type_out, true);
}

int parse_resource_record_flat(const uint8_t *packet, size_t packet_len, size_t *offset, zone_arena_t *arena, dns_record_t *rec, uint16_t *type_out) {
    return parse_rr(packet, packet_len, offset, arena, rec, type_out, false);
}

size_t dns_rdata_fixed_len(uint16_t type) {
    switch (type) {
        case 1:   return 4;    /* A: RFC 1035 3.4.1, a 32-bit address */
        case 28:  return 16;   /* AAAA: RFC 3596 2.2, a 128-bit address */
        case 104: return 10;   /* NID: RFC 6742 2.1.1, 16-bit Preference + 64-bit NodeID */
        case 105: return 6;    /* L32: RFC 6742 2.2.1, 16-bit Preference + 32-bit Locator32 */
        case 106: return 10;   /* L64: RFC 6742 2.3.1, 16-bit Preference + 64-bit Locator64 */
        case 108: return 6;    /* EUI48: RFC 7043 3.1, a 6-octet address */
        case 109: return 8;    /* EUI64: RFC 7043 4.1, an 8-octet address */
        default:  return 0;
    }
}

/* the number of <character-string>s (RFC 1035 3.3) that fill rd[0..len) exactly, or -1 */
static int rdata_char_strings(const uint8_t *rd, size_t len) {
    int n = 0;
    for (size_t p = 0; p < len; n++) {
        size_t l = rd[p++];
        if (len - p < l) return -1;
        p += l;
    }
    return n;
}

/* an uncompressed domain name at rd[*p] that ends inside the RDATA (RFC 3597 4), of at most 255 octets with its length octets and the root
 * label (RFC 1035 3.1) */
static const char *rdata_plain_name(const uint8_t *rd, size_t len, size_t *p) {
    const size_t start = *p;
    for (;;) {
        if (*p >= len) return "domain name in RDATA is not terminated";
        uint8_t l = rd[(*p)++];
        if (l == 0) return NULL;
        if (l > 63) return "domain name in RDATA is compressed or has an extended label (RFC 3597 4)";
        if (len - *p < l) return "domain name in RDATA runs past the end of the RDATA";
        *p += l;
        if (*p - start + 1 > 255) return "domain name in RDATA is longer than 255 octets (RFC 1035 3.1)";
    }
}

/* The type bit maps of NSEC, NSEC3 and CSYNC (RFC 4034 4.1.2, RFC 5155 3.2.1, RFC 7477 2.1.1) as BIND 9.20 typemap_test() (rdata.c) takes them: windows
 * in increasing order, 1-32 octets each, whose last octet is not 0, filling the rest of the RDATA; an empty map only where allow_empty (NSEC3: an empty
 * non-terminal, RFC 6840 6.4; CSYNC).  NULL when it holds. */
static const char *rdata_type_map(const uint8_t *b, size_t len, bool allow_empty) {
    int last = -1;
    for (size_t i = 0; i < len;) {
        if (len - i < 2) return "type bit map window is cut short (RFC 4034 4.1.2)";
        const unsigned win = b[i], wl = b[i + 1];
        i += 2;
        if ((int)win <= last) return "type bit map windows are not in increasing order (RFC 4034 4.1.2)";
        if (wl < 1 || wl > 32) return "type bit map window is not 1 to 32 octets long (RFC 4034 4.1.2)";
        if (len - i < wl) return "type bit map window runs past the end of the RDATA (RFC 4034 4.1.2)";
        if (b[i + wl - 1] == 0) return "type bit map window ends in a zero octet (RFC 4034 4.1.2: trailing zero octets MUST be omitted)";
        last = (int)win;
        i += wl;
    }
    if (!allow_empty && last < 0) return "NSEC has an empty type bit map (BIND 9.20: FORMERR)";
    return NULL;
}

const char *dns_bind_wire_text(dns_bind_wire_t r) {
    switch (r) {
    case DNS_BW_OK: return "success";
    case DNS_BW_BADLABEL: return "bad label type";
    case DNS_BW_DISALLOWED: return "disallowed (by application policy)";
    case DNS_BW_TOOLONG: return "name too long";
    case DNS_BW_FORMERR: return "FORMERR";
    case DNS_BW_EXTRADATA: return "extra input data";
    default: return "unexpected end of input";
    }
}

/* BIND 9.20 dns_name_fromwire() (name.c) with decompression not permitted, in its order: a label of 0-63 octets adds its length and
 * one to the name, more than 255 is "name too long" (RFC 1035 3.1) before the end of the RDATA is looked at; 64-191 is "bad label
 * type" (RFC 6891 5: extended labels are gone); 192 and up, a pointer, is "disallowed"; the end of the octets before the root label
 * is "unexpected end of input".  ptr_ends: a pointer ends the name instead (2 octets; the decoder that follows it checks the rest) */
dns_bind_wire_t dns_wire_name_bind(const uint8_t *rd, size_t len, size_t *p, unsigned *labels, bool ptr_ends) {
    size_t cur = *p, name_len = 0;
    unsigned n = 0;
    while (cur < len) {
        uint8_t l = rd[cur++];
        if (l <= 63) {
            n++;
            cur += l;
            name_len += (size_t)l + 1;
            if (name_len > 255) return DNS_BW_TOOLONG;
            if (l == 0) { *p = cur; if (labels) *labels = n; return DNS_BW_OK; }
        } else if (l < 192) {
            return DNS_BW_BADLABEL;
        } else if (!ptr_ends) {
            return DNS_BW_DISALLOWED;
        } else {
            if (cur >= len) return DNS_BW_END;
            *p = cur + 1;
            if (labels) *labels = 0;
            return DNS_BW_OK;
        }
    }
    return DNS_BW_END;
}

/* RFC 4034 appendix A.1.1, algorithm 254: "an unsigned length byte followed by a BER encoded Object Identifier (ISO OID) of that length".
 * BIND 9.20 check_private() (rdata.c) passes the octets after the length octet to OpenSSL d2i_ASN1_OBJECT() with that length and
 * wants it to take all of them.  This is that call of OpenSSL 3.5 (asn1_lib.c ASN1_get_object() and asn1_get_length(), a_object.c
 * d2i_ASN1_OBJECT() and ossl_c2i_ASN1_OBJECT()) without its allocation, rule for rule: any class, primitive or constructed, the tag
 * number 6 in the low or the high form; a definite length, short or long (leading zero octets skipped, at most sizeof(long) octets
 * left), within the length octet; at least one content octet, the last one below 0x80, no subidentifier that starts with 0x80 (X.690
 * 8.19.2).  An indefinite length takes no content, so it never passes. */
static bool private_oid_ok(const uint8_t *a, size_t n) {
    if (n < 1 || (size_t)a[0] + 1 > n) return false;
    const uint8_t *const start = a + 1, *p = start;
    const long omax = a[0];
    long max = omax;
    if (omax <= 0) return false;
    const bool constructed = (p[0] & 0x20) != 0;
    long tag;
    if ((p[0] & 0x1f) == 0x1f) {                 /* the high tag number form */
        p++;
        if (--max == 0) return false;
        long l = 0;
        while (*p & 0x80) {
            l <<= 7;
            l |= *p++ & 0x7f;
            if (--max == 0) return false;
            if (l > (INT_MAX >> 7)) return false;
        }
        l <<= 7;
        l |= *p++ & 0x7f;
        tag = l;
        if (--max == 0) return false;
    } else {
        tag = p[0] & 0x1f;
        p++;
        if (--max == 0) return false;
    }
    long plen;
    bool inf = false;
    max--;                                       /* (max is at least 1 here: asn1_get_length()'s first test holds) */
    if (*p == 0x80) {
        inf = true;
        p++;
        plen = 0;
    } else {
        int i = *p & 0x7f;
        if (*p++ & 0x80) {
            if (max < i) return false;
            while (i > 0 && *p == 0) { p++; i--; }
            if (i > (int)sizeof(long)) return false;
            unsigned long ret = 0;
            while (i > 0) { ret <<= 8; ret |= *p++; i--; }
            if (ret > (unsigned long)LONG_MAX) return false;
            plen = (long)ret;
        } else {
            plen = i;
        }
    }
    if (inf && !constructed) return false;
    if (plen > omax - (long)(p - start)) return false;
    if (tag != 6) return false;                  /* V_ASN1_OBJECT */
    if (plen <= 0 || (p[plen - 1] & 0x80)) return false;
    for (long i = 0; i < plen; i++)
        if (p[i] == 0x80 && (i == 0 || !(p[i - 1] & 0x80))) return false;
    p += plen;
    return p - start == omax;                    /* BIND: (in - sr.base) != (*sr.base + 1) is FORMERR */
}

/* BIND 9.20 check_private() (rdata.c): the key of a KEY / DNSKEY / CDNSKEY / RKEY and the signature of an RRSIG / SIG of algorithm 253
 * start with an uncompressed domain name, those of algorithm 254 with a length octet and an OID (RFC 4034 appendix A.1.1) */
dns_bind_wire_t dns_dnssec_private_area_check(uint8_t alg, const uint8_t *a, size_t n) {
    if (alg == 253) {   /* PRIVATEDNS: "a wire encoded domain name, which MUST NOT be compressed" (nothing has to follow it) */
        size_t p = 0;
        return dns_wire_name_bind(a, n, &p, NULL, false);
    }
    if (alg == 254) return private_oid_ok(a, n) ? DNS_BW_OK : DNS_BW_FORMERR;   /* PRIVATEOID */
    return DNS_BW_OK;
}

/* BIND 9.20 fromwire of KEY (25), DNSKEY (48), RKEY (57), CDNSKEY (60) (key_25.c generic_fromwire_key()), RRSIG (46, rrsig_46.c) and SIG
 * (24, sig_24.c), with the "extra input data" of dns_rdata_fromwire() (rdata.c); DNS_BW_OK for another type.  *part says what failed. */
dns_bind_wire_t dns_dnssec_rdata_bind_check(uint16_t type, const uint8_t *rd, size_t len, bool sig_ptr_ok, dns_bw_part_t *part) {
    dns_bw_part_t pt = DNS_BWP_FIXED;
    dns_bind_wire_t r = DNS_BW_OK;
    switch (type) {
    case 25: case 48: case 57: case 60: {
        if (len < 4) { r = DNS_BW_END; break; }
        const unsigned flags = (unsigned)((rd[0] << 8) | rd[1]);
        if (type == 57 && flags != 0) { pt = DNS_BWP_FLAGS; r = DNS_BW_FORMERR; break; }   /* RKEY: the flags field is 0 */
        if (type == 25 && (flags & 0xC000) == 0xC000) {   /* KEY: "no key information" (RFC 2535 3.1.2): the RR stops after the algorithm */
            if (len > 4) { pt = DNS_BWP_NOKEY; r = DNS_BW_EXTRADATA; }
            break;
        }
        pt = DNS_BWP_AREA;
        if (len == 4) { r = DNS_BW_END; break; }
        pt = DNS_BWP_PRIVATE;
        r = dns_dnssec_private_area_check(rd[3], rd + 4, len - 4);
        break;
    }
    case 24: case 46: {
        if (len < 18) { r = DNS_BW_END; break; }
        size_t p = 18;
        unsigned labels = 0;
        pt = DNS_BWP_NAME;
        if ((r = dns_wire_name_bind(rd, len, &p, &labels, type == 24 && sig_ptr_ok)) != DNS_BW_OK) break;
        /* RRSIG: the Labels field does not count the root (RFC 4034 3.1.3); a signer of more labels than the owner cannot be its zone
         * (RFC 4035 5.3.1) */
        if (type == 46 && (unsigned)rd[3] + 1 < labels) { pt = DNS_BWP_LABELS; r = DNS_BW_FORMERR; break; }
        pt = DNS_BWP_AREA;
        if (p == len) { r = type == 46 ? DNS_BW_FORMERR : DNS_BW_END; break; }
        pt = DNS_BWP_PRIVATE;
        r = dns_dnssec_private_area_check(rd[2], rd + p, len - p);
        break;
    }
    default:
        break;
    }
    if (part) *part = pt;
    return r;
}

/* the reason of a fault of dns_dnssec_rdata_bind_check() in the words of the zone checks (static text) */
static const char *key_sig_fault_text(uint16_t type, dns_bw_part_t pt, dns_bind_wire_t r) {
    const bool sig = type == 24 || type == 46;
    switch (pt) {
    case DNS_BWP_FIXED:
        return sig ? (type == 46 ? "RRSIG RDATA is shorter than its fixed fields (RFC 4034 3.1)" : "SIG RDATA is shorter than its fixed fields (RFC 2535 4.1)")
                   : "KEY RDATA is shorter than its flags, protocol and algorithm (RFC 2535 3.1, RFC 4034 2.1)";
    case DNS_BWP_FLAGS:
        return "RKEY flags field is not 0 (draft-reid-dnsext-rkey-00 3; BIND: FORMERR)";
    case DNS_BWP_NOKEY:
        return "KEY with the no-key flags (RFC 2535 3.1.2: the RR stops after the algorithm octet) has a key field (BIND: extra input data)";
    case DNS_BWP_NAME:
        switch (r) {
        case DNS_BW_BADLABEL: return "signer's name in RDATA has an extended label type (RFC 6891 5; BIND: bad label type)";
        case DNS_BW_DISALLOWED: return "signer's name in RDATA is compressed (RFC 4034 3.1.7: MUST NOT; BIND: disallowed)";
        case DNS_BW_TOOLONG: return "signer's name in RDATA is longer than 255 octets (RFC 1035 3.1; BIND: name too long)";
        default: return "signer's name in RDATA does not end inside it (BIND: unexpected end of input)";
        }
    case DNS_BWP_LABELS:
        return "RRSIG signer has more labels than the Labels field (RFC 4035 5.3.1; BIND: FORMERR)";
    case DNS_BWP_AREA:
        return sig ? (type == 46 ? "RRSIG has no signature (RFC 4034 3.1.8; BIND: FORMERR)" : "SIG has no signature (RFC 2535 4.1.8; BIND: unexpected end of input)")
                   : "public key field is empty (RFC 4034 2.1.4, RFC 2535 3.1; BIND: unexpected end of input)";
    default:
        switch (r) {
        case DNS_BW_FORMERR:
            return "key or signature of algorithm 254 (PRIVATEOID) does not start with a length octet and a BER encoded OID of that length (RFC 4034 appendix A.1.1; BIND: FORMERR)";
        case DNS_BW_BADLABEL:
            return "key or signature of algorithm 253 (PRIVATEDNS) starts with a name with an extended label type (RFC 4034 appendix A.1.1, RFC 6891 5; BIND: bad label type)";
        case DNS_BW_DISALLOWED:
            return "key or signature of algorithm 253 (PRIVATEDNS) starts with a compressed name (RFC 4034 appendix A.1.1: MUST NOT be compressed; BIND: disallowed)";
        case DNS_BW_TOOLONG:
            return "key or signature of algorithm 253 (PRIVATEDNS) starts with a name longer than 255 octets (RFC 4034 appendix A.1.1, RFC 1035 3.1; BIND: name too long)";
        default:
            return "key or signature of algorithm 253 (PRIVATEDNS) does not start with a domain name that ends inside it (RFC 4034 appendix A.1.1; BIND: unexpected end of input)";
        }
    }
}

/* UTF-8 (RFC 3629 4) as BIND 9.20 checks it (isc_utf8_valid): no overlong form, nothing above U+10FFFF; the surrogates pass */
size_t dns_utf8_seq_len(const uint8_t *v, size_t n) {
    if (v[0] < 0x80) return 1;
    size_t l = (v[0] & 0xE0) == 0xC0 ? 2 : (v[0] & 0xF0) == 0xE0 ? 3 : (v[0] & 0xF8) == 0xF0 ? 4 : 0;
    if (l == 0 || n < l) return 0;
    uint32_t cp = v[0] & (0x7F >> l);
    for (size_t i = 1; i < l; i++) {
        if ((v[i] & 0xC0) != 0x80) return 0;
        cp = (cp << 6) | (v[i] & 0x3F);
    }
    if ((l == 2 && cp < 0x80) || (l == 3 && cp < 0x800) || (l == 4 && (cp < 0x10000 || cp > 0x10FFFF))) return 0;
    return l;
}

/* dohpath (RFC 9461 5): "a URI Template in relative form (RFC 6570, Section 1.1) encoded in UTF-8" that "MUST contain a "dns" variable",
 * checked as BIND 9.20 checks it (named-checkzone 9.20.31 is the reference; also for key7 and from the wire): it begins with '/'; outside
 * an expression any UTF-8 text, a '%' with two hex digits; an expression is '{', an operator of RFC 6570 2.2 level 2 or 3 except ';'
 * ("+#./?&"), then varspecs separated by ',' and '}'; a varname is ALPHA / DIGIT / '_' / pct-encoded (no '.'), with '*' or ':' and a
 * max-length of 1-9999 (RFC 6570 2.3, 2.4); some varname is "dns", written as such */
static const char *svcb_dohpath_check(const uint8_t *v, size_t n) {
    if (n == 0 || v[0] != '/') return "dohpath is not a relative URI template that begins with '/' (RFC 9461 5)";
    bool dns = false;
    for (size_t i = 0; i < n;) {
        if (v[i] >= 0x80) {
            size_t l = dns_utf8_seq_len(v + i, n - i);
            if (l == 0) return "dohpath is not UTF-8 (RFC 9461 5, RFC 3629)";
            i += l;
            continue;
        }
        if (v[i] == '%') {
            if (!(i + 2 < n && isxdigit(v[i + 1]) && isxdigit(v[i + 2]))) return "dohpath has a '%' without two hex digits (RFC 6570 2.1)";
            i += 3;
            continue;
        }
        if (v[i++] != '{') continue;
        if (i < n && v[i] && strchr("+#./?&", v[i])) i++;
        for (;;) {
            const size_t from = i;
            bool pct = false;
            while (i < n) {
                if (isalnum(v[i]) || v[i] == '_') {
                    i++;
                } else if (v[i] == '%' && i + 2 < n && isxdigit(v[i + 1]) && isxdigit(v[i + 2])) {
                    pct = true;
                    i += 3;
                } else {
                    break;
                }
            }
            if (i == from) return "dohpath has an expression without a variable name (RFC 6570 2.2, 2.3)";
            if (!pct && i - from == 3 && memcmp(v + from, "dns", 3) == 0) dns = true;
            if (i < n && v[i] == '*') {
                i++;
            } else if (i < n && v[i] == ':') {
                size_t d = ++i;
                if (i < n && v[i] >= '1' && v[i] <= '9')
                    while (i < n && i - d < 4 && isdigit(v[i])) i++;
                if (i == d) return "dohpath has a prefix that is not 1-9999 (RFC 6570 2.4.1)";
            }
            if (i < n && v[i] == ',') {
                i++;
                continue;
            }
            if (i < n && v[i] == '}') {
                i++;
                break;
            }
            return "dohpath has an expression that is not {[operator]varspec,...} (RFC 6570 2.2; the operator ';' is refused as BIND does)";
        }
    }
    return dns ? NULL : "dohpath has no variable \"dns\" (RFC 9461 5)";
}

/* The SvcParams of SVCB / HTTPS (RFC 9460 2.2): key 2, length 2, value, filling the RDATA; keys in strictly increasing order (so
 * none twice).  The values of the keys with a defined format: mandatory (8: two-octet keys in increasing order, at least one, not
 * key 0, each present in the RR), alpn (7.1.1: one or more non-empty alpn-ids filling the value), no-default-alpn (7.1.1: empty,
 * and alpn present), port (7.2: 2 octets), ipv4hint / ipv6hint (7.3: a non-empty list of 4 / 16 octet addresses), ohttp
 * (RFC 9540 4: empty), dohpath (RFC 9461 5: svcb_dohpath_check()), tls-supported-groups (key 9, draft-ietf-tls-key-share-prediction-05 3.1: a non-empty
 * list of 2-octet numbers without a repeat).  ech (5) and unknown keys are opaque. */
static __attribute__((noinline)) bool svcb_groups_has_dup_large(const uint8_t *v, size_t vl) {
    uint8_t seen[65536 / 8];
    memset(seen, 0, sizeof(seen));
    for (size_t i = 0; i < vl; i += 2) {
        const unsigned g = (unsigned)((v[i] << 8) | v[i + 1]);
        if (seen[g >> 3] & (1u << (g & 7))) return true;
        seen[g >> 3] |= (uint8_t)(1u << (g & 7));
    }
    return false;
}

static const char *svcb_params_check(const uint8_t *s, size_t len, bool registry) {
    long prev = -1;
    bool have_alpn = false, have_nda = false;
    size_t mand_off = 0, mand_len = 0;
    bool have_mand = false;
    for (size_t p = 0; p < len;) {
        if (len - p < 4) return "SvcParam is cut short (RFC 9460 2.2)";
        unsigned key = (unsigned)((s[p] << 8) | s[p + 1]);
        size_t vl = (size_t)((s[p + 2] << 8) | s[p + 3]);
        p += 4;
        if (len - p < vl) return "SvcParam value runs past the end of the RDATA (RFC 9460 2.2)";
        if ((long)key <= prev) return "SvcParamKeys are not in strictly increasing order (RFC 9460 2.2)";
        prev = (long)key;
        const uint8_t *v = s + p;
        switch (key) {
        case 0:
            if (vl == 0 || vl % 2) return "mandatory value is not a non-empty list of keys (RFC 9460 8)";
            for (size_t i = 0; i < vl; i += 2) {
                unsigned k = (unsigned)((v[i] << 8) | v[i + 1]);
                if (k == 0) return "mandatory lists the key mandatory (RFC 9460 8: MUST NOT)";
                if (i && k <= (unsigned)((v[i - 2] << 8) | v[i - 1])) return "mandatory keys are not in strictly increasing order (RFC 9460 8)";
            }
            have_mand = true; mand_off = p; mand_len = vl;
            break;
        case 1:
            if (vl == 0) return "alpn value is empty (RFC 9460 7.1.1)";
            for (size_t i = 0; i < vl;) {
                size_t l = v[i++];
                if (l == 0 || vl - i < l) return "alpn value is not a list of non-empty alpn-ids (RFC 9460 7.1.1)";
                i += l;
            }
            have_alpn = true;
            break;
        case 2:
            if (vl != 0) return "no-default-alpn value is not empty (RFC 9460 7.1.1)";
            have_nda = true;
            break;
        case 3:
            if (vl != 2) return "port value is not 2 octets (RFC 9460 7.2)";
            break;
        case 4:
            if (vl == 0 || vl % 4) return "ipv4hint value is not a list of IPv4 addresses (RFC 9460 7.3)";
            break;
        case 6:
            if (vl == 0 || vl % 16) return "ipv6hint value is not a list of IPv6 addresses (RFC 9460 7.3)";
            break;
        case 7: {
            const char *w = svcb_dohpath_check(v, vl);
            if (w) return w;
            break;
        }
        case 8:
            if (registry && vl != 0) return "ohttp value is not empty (RFC 9540 4)";
            break;
        case 9: {
            if (!registry) break;
            /* tls-supported-groups: "a sequence of 2-octet numeric values ... An empty list of values is invalid, as is a list containing duplicates"
             * (draft-ietf-tls-key-share-prediction-05 3.1) */
            if (vl == 0 || vl % 2) return "tls-supported-groups value is not a non-empty list of 2-octet group numbers (draft-ietf-tls-key-share-prediction-05 3.1)";
            if (vl > 64) {
                if (svcb_groups_has_dup_large(v, vl)) return "tls-supported-groups lists a group twice (draft-ietf-tls-key-share-prediction-05 3.1)";
            } else {
                for (size_t i = 0; i < vl; i += 2)
                    for (size_t j = i + 2; j < vl; j += 2)
                        if (v[i] == v[j] && v[i + 1] == v[j + 1]) return "tls-supported-groups lists a group twice (draft-ietf-tls-key-share-prediction-05 3.1)";
            }
            break;
        }
        default:
            break;
        }
        p += vl;
    }
    if (have_nda && !have_alpn) return "no-default-alpn without alpn (RFC 9460 7.1.1)";
    if (have_mand) {
        /* every key that mandatory lists is in the RR (RFC 9460 8) */
        for (size_t i = 0; i < mand_len; i += 2) {
            unsigned k = (unsigned)((s[mand_off + i] << 8) | s[mand_off + i + 1]);
            bool found = false;
            for (size_t p = 0; p + 4 <= len && !found;) {
                unsigned key = (unsigned)((s[p] << 8) | s[p + 1]);
                size_t vl = (size_t)((s[p + 2] << 8) | s[p + 3]);
                if (key == k) found = true;
                p += 4 + vl;
            }
            if (!found) return "mandatory lists a key that the RR does not have (RFC 9460 8)";
        }
    }
    return NULL;
}

/* is the first label of the owner (text, up to its first unescaped '.') s[0..n) equal to "_dns" (any case), or "_<port>" (a decimal number
 * 0-65535 without a leading zero) followed by the label "_dns": the names of RFC 9461 3, as BIND's dns_name_isdnssvcb() takes them.  A label
 * with an escape is none of them */
static bool svcb_dns_label(const char *s, size_t n) { return n == 4 && strncasecmp(s, "_dns", 4) == 0; }

static bool svcb_dns_owner(const char *owner) {
    const char *dot = strchr(owner, '.');
    size_t n = dot ? (size_t)(dot - owner) : strlen(owner);
    if (memchr(owner, '\\', n)) return false;
    if (svcb_dns_label(owner, n)) return true;
    if (n < 2 || n > 6 || owner[0] != '_' || (owner[1] == '0' && n > 2) || !dot) return false;
    unsigned long port = 0;
    for (size_t i = 1; i < n; i++) {
        if (!isdigit((unsigned char)owner[i])) return false;
        port = port * 10 + (unsigned long)(owner[i] - '0');
    }
    if (port > 65535) return false;
    const char *l2 = dot + 1, *dot2 = strchr(l2, '.');
    return svcb_dns_label(l2, dot2 ? (size_t)(dot2 - l2) : strlen(l2));
}

/* BIND 9.20 isc_regex_validate() (lib/isc/regex.c), the check of a regular expression in the "C" locale that txt_valid_regex() makes on the
 * regexp field of a NAPTR: the number of subexpressions, or -1 when BIND does not take it */
static int bind_regex_validate(const char *c) {
    enum { RX_NONE, RX_BRACKET, RX_BOUND, RX_CE, RX_EC, RX_CC } state = RX_NONE;
    static const char *const cc[] = { ":alnum:", ":digit:", ":punct:", ":alpha:", ":graph:", ":space:", ":blank:", ":lower:", ":upper:", ":cntrl:",
                                      ":print:", ":xdigit:" };
    bool seen_comma = false, seen_high = false, seen_char = false, seen_ec = false, seen_ce = false, have_atom = false, empty_ok = false, neg = false,
         was_multiple = false;
    int group = 0, range = 0, sub = 0, range_start = 0;
    unsigned low = 0, high = 0;
    const char *ccname = NULL;
    if (*c == 0) return -1;
    while (*c != 0) {
        switch (state) {
        case RX_NONE:
            switch (*c) {
            case '\\':
                ++c;
                if (*c >= '1' && *c <= '9') {
                    if (*c - '0' > sub) return -1;              /* bad back reference */
                    have_atom = true;
                    was_multiple = false;
                    ++c;
                    break;
                }
                if (*c == 0) return -1;                         /* escaped end of string */
                goto literal;
            case '[':
                ++c;
                neg = false;
                was_multiple = false;
                seen_char = false;
                state = RX_BRACKET;
                break;
            case '{':
                if (c[1] >= '0' && c[1] <= '9') {
                    if (!have_atom || was_multiple) return -1;
                    seen_comma = false;
                    seen_high = false;
                    low = high = 0;
                    state = RX_BOUND;
                    ++c;
                    have_atom = true;
                    was_multiple = true;
                    break;
                }
                goto literal;
            case '(':
                have_atom = false;
                was_multiple = false;
                empty_ok = true;
                ++group;
                ++sub;
                ++c;
                break;
            case ')':
                if (group && !have_atom && !empty_ok) return -1;   /* empty alternative */
                have_atom = true;
                was_multiple = false;
                if (group != 0) --group;
                ++c;
                break;
            case '|':
                if (!have_atom) return -1;
                have_atom = false;
                empty_ok = false;
                was_multiple = false;
                ++c;
                break;
            case '^': case '$':
                have_atom = true;
                was_multiple = true;
                ++c;
                break;
            case '+': case '*': case '?':
                if (was_multiple || !have_atom) return -1;
                have_atom = true;
                was_multiple = true;
                ++c;
                break;
            default:
            literal:
                have_atom = true;
                was_multiple = false;
                ++c;
                break;
            }
            break;
        case RX_BOUND:
            if (*c >= '0' && *c <= '9') {
                if (!seen_comma) {
                    low = low * 10 + (unsigned)(*c - '0');
                    if (low > 255) return -1;
                } else {
                    seen_high = true;
                    high = high * 10 + (unsigned)(*c - '0');
                    if (high > 255) return -1;
                }
                ++c;
            } else if (*c == ',') {
                if (seen_comma) return -1;
                seen_comma = true;
                ++c;
            } else if (*c == '}') {
                if (seen_high && low > high) return -1;
                seen_comma = false;
                state = RX_NONE;
                ++c;
            } else {
                return -1;                                      /* not a digit or a comma */
            }
            break;
        case RX_BRACKET:
            switch (*c) {
            case '^':
                if (seen_char || neg) goto inside;
                neg = true;
                ++c;
                break;
            case '-':
                if (range == 2 || !seen_char) goto inside;
                if (range == 1) return -1;                      /* bad range */
                range = 2;
                ++c;
                break;
            case '[':
                ++c;
                switch (*c) {
                case '.':
                    if (range != 0) --range;
                    ++c;
                    state = RX_CE;
                    seen_ce = false;
                    break;
                case '=':
                    if (range == 2) return -1;
                    ++c;
                    state = RX_EC;
                    seen_ec = false;
                    break;
                case ':':
                    if (range == 2) return -1;
                    ccname = c;
                    ++c;
                    state = RX_CC;
                    break;
                }
                seen_char = true;
                break;
            case ']':
                if (!c[1] && !seen_char) return -1;             /* unfinished brace */
                if (!seen_char) goto inside;
                ++c;
                range = 0;
                have_atom = true;
                state = RX_NONE;
                break;
            default:
            inside:
                seen_char = true;
                if (range == 2 && (*c & 0xff) < range_start) return -1;   /* out of order range */
                if (range != 0) --range;
                range_start = *c & 0xff;
                ++c;
                break;
            }
            break;
        case RX_CE:
            if (*c == '.') {
                ++c;
                if (*c == ']') {
                    if (!seen_ce) return -1;
                    ++c;
                    state = RX_BRACKET;
                } else {
                    range_start = seen_ce ? 256 : '.';
                    seen_ce = true;
                }
            } else {
                range_start = seen_ce ? 256 : (*c & 0xff);
                seen_ce = true;
                ++c;
            }
            break;
        case RX_EC:
            if (*c == '=') {
                ++c;
                if (*c == ']') {
                    if (!seen_ec) return -1;
                    ++c;
                    state = RX_BRACKET;
                } else {
                    seen_ec = true;
                }
            } else {
                seen_ec = true;
                ++c;
            }
            break;
        case RX_CC:
            if (*c == ':') {
                ++c;
                if (*c == ']') {
                    bool found = false;
                    for (size_t i = 0; i < sizeof(cc) / sizeof(cc[0]); i++)
                        if (strlen(cc[i]) == (size_t)(c - ccname) && strncmp(cc[i], ccname, strlen(cc[i])) == 0) found = true;
                    if (!found) return -1;                      /* unknown character class */
                    ++c;
                    state = RX_BRACKET;
                }
            } else {
                ++c;
            }
            break;
        }
    }
    if (group != 0 || state != RX_NONE || !have_atom) return -1;
    return sub;
}

/* BIND 9.20 txt_valid_regex() (naptr_35.c): the regexp field of a NAPTR (a <character-string> at t) is empty, or "delim ERE delim replacement delim
 * flags" (RFC 3403 4.1) with a delimiter that is no digit, backslash, 'i' or NUL, the flag 'i' only, no NUL, and back references \1 - \9 in the
 * replacement that the ERE has groups for.  true when BIND takes it (else DNS_R_SYNTAX).  t holds the length octet and the octets of the string (the caller checked that they are there). */
bool dns_naptr_regexp_ok(const uint8_t *t) {
    unsigned len = *t++, nsub = 0;
    if (len == 0) return true;
    const uint8_t delim = *t++;
    len--;
    if ((delim >= '0' && delim <= '9') || delim == '\\' || delim == 'i' || delim == 0) return false;
    char regex[256];
    size_t w = 0;
    bool flags = false, replace = false;
    while (len-- > 0) {
        uint8_t c = *t++;
        if (c == 0) return false;
        if (c == delim && !replace) { replace = true; continue; }
        if (c == delim && !flags) { flags = true; continue; }
        if (c == delim) return false;
        if (flags) {
            if (c == 'i') continue;
            return false;
        }
        if (!replace) regex[w++] = (char)c;
        if (c == '\\') {
            if (len == 0) return false;
            c = *t++;
            if (c == 0) return false;
            len--;
            if (replace) {
                if (c == '0') return false;
                if (c >= '1' && c <= '9' && nsub < (unsigned)(c - '0')) nsub = (unsigned)(c - '0');
            }
            if (!replace) regex[w++] = (char)c;
        }
    }
    if (!flags) return false;
    regex[w] = '\0';
    const int n = bind_regex_validate(regex);
    return n >= 0 && nsub <= (unsigned)n;
}

/* BIND 9.20 checkowner_nsec3() (nsec3_50.c): the first label of an NSEC3 owner, c[0..n) (the octets after its length octet), decodes as base32hex
 * without padding (isc_base32hexnp_decoderegion(): the bits after the last octet are 0) into at most 39 octets (NSEC3_MAX_HASH_LENGTH).  BIND applies
 * it to every NSEC3 of a message (getsection(): "bad owner name") and of a zone it loads (master.c, zone.c: "bad owner name (check-names)", an error
 * for check-names warn too; dnssec-signzone / dnssec-verify do not check it) */
bool dns_nsec3_owner_label_ok(const uint8_t *c, size_t n) {
    unsigned v[8], digits = 0, out = 0;
    for (size_t i = 0; i < n; i++) {
        const uint8_t ch = c[i];
        if (ch >= '0' && ch <= '9') v[digits] = ch - '0';
        else if (ch >= 'A' && ch <= 'V') v[digits] = ch - 'A' + 10;
        else if (ch >= 'a' && ch <= 'v') v[digits] = ch - 'a' + 10;
        else return false;
        if (++digits == 8) {
            out += 5;
            digits = 0;
        }
    }
    switch (digits) {   /* base32_decode_finish(): the padding BIND adds, and the bits it must not find */
    case 0: break;
    case 2: if (v[1] & 0x03) return false; out += 1; break;
    case 4: if (v[3] & 0x0F) return false; out += 2; break;
    case 5: if (v[4] & 0x01) return false; out += 3; break;
    case 7: if (v[6] & 0x07) return false; out += 4; break;
    default: return false;
    }
    return out <= 39;
}

/* the owner as text (escapes as RFC 1035 5.1 writes them): its first label written out, then dns_nsec3_owner_label_ok() */
bool dns_nsec3_owner_text_ok(const char *owner) {
    uint8_t wn[256];
    long wl = owner ? write_uncompressed_name(wn, 0, sizeof(wn), owner) : -1;
    if (wl <= 0 || wn[0] > 63 || (long)wn[0] + 1 > wl) return false;
    return dns_nsec3_owner_label_ok(wn + 1, wn[0]);
}

bool dns_svcb_dohpath_ok(const uint8_t *v, size_t n) { return svcb_dohpath_check(v, n) == NULL; }

const char *dns_svcb_registry_check(const uint8_t *rd, size_t len) {
    size_t p = 2;
    if (len < 3 || rdata_plain_name(rd, len, &p) != NULL) return NULL;   /* (the structure check refuses it) */
    return svcb_params_check(rd + p, len - p, true);
}

int dns_rdata_bind_rcode(uint16_t type, const uint8_t *rd, size_t len) {
    if (type == 45 && len >= 3 && rd[1] > 3) return 2;                    /* fromwire_ipseckey(): ISC_R_NOTIMPLEMENTED */
    if (type == 30) {                                                     /* fromwire_nxt(): a name that reads, then DNS_R_BADBITMAP */
        size_t p = 0;
        if (dns_wire_name_bind(rd, len, &p, NULL, true) == DNS_BW_OK) return 2;
    }
    if (type == 24 || type == 25 || type == 46 || type == 48 || type == 57 || type == 60) {
        /* check_private(): the name of algorithm 253 read without decompression, a pointer is DNS_R_DISALLOWED (REFUSED) */
        if (dns_dnssec_rdata_bind_check(type, rd, len, true, NULL) == DNS_BW_DISALLOWED) return 5;
    }
    return 1;
}

bool dns_tlsa_data_size_ok(const uint8_t *rd, size_t len) {
    if (len < 4) return true;                                             /* (the structure check refuses it) */
    const size_t want = rd[2] == 1 ? 32 : rd[2] == 2 ? 64 : 0;
    return !want || len - 3 == want;
}

const char *dns_svcb_bind_check(const char *owner, const uint8_t *rd, size_t len, bool *alias) {
    if (alias) *alias = false;
    size_t p = 2;
    if (len < 3 || rdata_plain_name(rd, len, &p) != NULL) return NULL;   /* (the structure check refuses it) */
    const bool params = p < len;
    if (rd[0] == 0 && rd[1] == 0 && params) {
        if (alias) *alias = true;
        return "SVCB in AliasMode (SvcPriority 0) with SvcParams (RFC 9460 2.4.2: \"SHOULD NOT\"; BIND: unexpected service parameter keys)";
    }
    if (!owner || !svcb_dns_owner(owner)) return NULL;
    const uint8_t *alpn = NULL;
    size_t alpn_len = 0;
    bool dohpath = false;
    while (len - p >= 4) {
        unsigned key = (unsigned)((rd[p] << 8) | rd[p + 1]);
        size_t vl = (size_t)((rd[p + 2] << 8) | rd[p + 3]);
        p += 4;
        if (len - p < vl) break;
        if (key == 1) { alpn = rd + p; alpn_len = vl; }
        if (key == 7) dohpath = true;
        p += vl;
    }
    if (!alpn) return "SVCB of a DNS server (_dns) without alpn (RFC 9461 4.1; BIND: no ALPN)";
    bool http = false;
    for (size_t i = 0; i < alpn_len && !http;) {
        size_t l = alpn[i++];
        if (alpn_len - i < l) break;
        static const char *const ids[] = { "http/0.9", "http/1.0", "http/1.1", "h2", "h2c", "h3" };   /* the HTTP ids of the ALPN registry, as BIND has them */
        for (size_t k = 0; k < sizeof(ids) / sizeof(ids[0]); k++)
            if (strlen(ids[k]) == l && memcmp(ids[k], alpn + i, l) == 0) http = true;
        i += l;
    }
    if (http && !dohpath) return "SVCB of a DNS server (_dns) whose alpn names HTTP (h2, h3, ...) without dohpath (RFC 9461 5: \"MUST be present\"; BIND: no DOHPATH)";
    return NULL;
}

bool dns_rdata_has_structure_rule(uint16_t type) {
    if (dns_rdata_fixed_len(type)) return true;
    switch (type) {   /* the types of the switch of dns_rdata_structure_check() (tests/test_zone_parser_paths.c checks that the two agree) */
    case 11: case 13: case 16: case 19: case 20: case 22: case 24: case 25: case 27: case 29: case 30: case 31: case 32: case 34: case 35: case 37: case 38:
    case 40: case 42: case 43: case 44: case 45: case 46: case 47: case 48: case 49: case 50: case 51: case 52: case 53: case 55: case 56: case 57: case 58:
    case 59: case 60: case 61: case 62: case 63: case 64: case 65: case 66: case 67: case 68:
    case 99: case 256: case 257: case 258: case 259: case 260: case 261: case 262: case 32768: case 32769:
        return true;
    default:
        return false;
    }
}

dns_rdata_fault_t dns_rdata_structure_check(uint16_t type, const uint8_t *rd, size_t len, const char **why) {
    const char *w = NULL;
    dns_rdata_fault_t f = DNS_RDF_OTHER;
    size_t fixed = dns_rdata_fixed_len(type);
    if (fixed) {
        if (len != fixed) { w = "RDATA has the wrong length for this fixed-size record type"; f = DNS_RDF_FIXED_SIZE; }
        goto out;
    }
    switch (type) {
    case 13: {   /* HINFO: CPU and OS, two <character-string>s (RFC 1035 3.3.2) */
        if (rdata_char_strings(rd, len) != 2) { w = "HINFO RDATA must be exactly two <character-string>s (RFC 1035 3.3.2)"; f = DNS_RDF_HINFO; }
        break;
    }
    case 19:     /* X25: one <character-string>, the PSDN address (RFC 1183 3.1), of 4 decimal digits or more, as BIND 9.20 fromwire_x25() (FORMERR) */
        if (len < 5 || rd[0] != len - 1) { w = "X25 RDATA must be one <character-string> of at least 4 digits (RFC 1183 3.1)"; break; }
        for (size_t i = 1; i < len; i++)
            if (rd[i] < '0' || rd[i] > '9') { w = "X25 PSDN address has a character that is not a decimal digit (RFC 1183 3.1)"; break; }
        break;
    case 20: {   /* ISDN: the ISDN address and an optional subaddress (RFC 1183 3.2) */
        int n = rdata_char_strings(rd, len);
        if (n != 1 && n != 2) w = "ISDN RDATA must be one or two <character-string>s (RFC 1183 3.2)";
        break;
    }
    case 27:     /* GPOS: longitude, latitude, altitude (RFC 1712 3) */
        if (rdata_char_strings(rd, len) != 3) w = "GPOS RDATA must be three <character-string>s (RFC 1712 3)";
        break;
    case 16: case 56: case 99: case 258: case 261: case 262:
        /* TXT and the TXT-like types (NINFO, SPF, AVC, RESINFO, WALLET): one or more <character-string>s that fill the RDATA
         * (RFC 1035 3.3.14; RFC 7208 3, RFC 9606 4; BIND generic_fromwire_txt()) */
        if (len == 0) w = "RDATA must hold at least one <character-string> (RFC 1035 3.3.14)";
        else if (rdata_char_strings(rd, len) < 0) w = "<character-string> runs past the end of the RDATA (RFC 1035 3.3.14)";
        break;
    case 11:     /* WKS: a 32-bit address, an 8-bit protocol, a bit map (RFC 1035 3.4.2) of the ports 0-65535, without a last octet of 0, as BIND 9.20
                  * fromwire_in_wks() (FORMERR; a longer bit map is "extra input data") */
        if (len < 5) w = "WKS RDATA is shorter than an address and a protocol (RFC 1035 3.4.2)";
        else if (len > 5 + 8192) w = "WKS bit map is longer than the 8192 octets of 65536 ports (RFC 1035 3.4.2)";
        else if (len > 5 && rd[len - 1] == 0) w = "WKS bit map ends in a zero octet (BIND 9.20: FORMERR)";
        break;
    case 29:     /* LOC: version 0 has 16 octets (RFC 1876 2); another version is not defined, its RDATA is taken as it is */
        if (len < 1) { w = "LOC RDATA is empty (RFC 1876 2)"; break; }
        if (rd[0] != 0) break;
        if (len != 16) { w = "LOC version 0 RDATA must be 16 octets (RFC 1876 2)"; break; }
        /* SIZE, HORIZ PRE, VERT PRE: a mantissa 1-9 and an exponent 0-9, or 0 (RFC 1876 2); LATITUDE 2^31 +- 90 degrees, LONGITUDE 2^31 +- 180
         * degrees in thousandths of a second of arc (RFC 1876 2), as BIND 9.20 fromwire_loc() (out of range) */
        for (int i = 1; i <= 3 && !w; i++)
            if (rd[i] != 0 && ((rd[i] & 0xF) > 9 || (rd[i] >> 4) > 9 || (rd[i] >> 4) == 0))
                w = "LOC size or precision is not a mantissa of 1-9 and an exponent of 0-9 (RFC 1876 2)";
        if (!w) {
            const uint32_t lat = (uint32_t)rd[4] << 24 | (uint32_t)rd[5] << 16 | (uint32_t)rd[6] << 8 | rd[7];
            const uint32_t lon = (uint32_t)rd[8] << 24 | (uint32_t)rd[9] << 16 | (uint32_t)rd[10] << 8 | rd[11];
            if (lat < 0x80000000UL - 90UL * 3600000 || lat > 0x80000000UL + 90UL * 3600000) w = "LOC latitude is beyond 90 degrees (RFC 1876 2)";
            else if (lon < 0x80000000UL - 180UL * 3600000 || lon > 0x80000000UL + 180UL * 3600000) w = "LOC longitude is beyond 180 degrees (RFC 1876 2)";
        }
        break;
    case 25: case 48: case 57: case 60:
        /* KEY (RFC 2535 3.1, RFC 3445), DNSKEY (RFC 4034 2.1), RKEY, CDNSKEY (RFC 7344 3.2): flags 2, protocol 1, algorithm 1, then the
         * key (none for a KEY of the no-key flags), whose start is a name or an OID for the private algorithms (RFC 4034 appendix A.1.1),
         * as BIND 9.20 generic_fromwire_key() and check_private() refuse it: the text form, "\#", a tinydns ':' line, a zone transfer,
         * an UPDATE and a zone image are all held to it */
    case 24: case 46: {
        /* SIG (RFC 2535 4.1), RRSIG (RFC 4034 3.1): 18 octets of fixed fields, the Signer's Name (MUST NOT be compressed, RFC 4034 3.1.7;
         * a SIG from the wire may be: the decoder decompresses it, RFC 3597 4), the signature, as BIND 9.20 fromwire_sig() /
         * fromwire_rrsig() and check_private() */
        dns_bw_part_t pt;
        dns_bind_wire_t r = dns_dnssec_rdata_bind_check(type, rd, len, true, &pt);
        if (r != DNS_BW_OK) w = key_sig_fault_text(type, pt, r);
        break;
    }
    case 47: {   /* NSEC: the Next Domain Name (MUST NOT be compressed, RFC 4034 4.1.1) and the type bit maps */
        size_t p = 0;
        w = rdata_plain_name(rd, len, &p);
        if (!w) w = rdata_type_map(rd + p, len - p, false);
        break;
    }
    case 50: case 51: {
        /* NSEC3 (RFC 5155 3.2): hash algorithm 1, flags 1, iterations 2, salt length 1, the salt, hash length 1, the next hashed owner name (SHA-1: 20
         * octets, RFC 5155 3.1.6; another algorithm 1 to 39, BIND NSEC3_MAX_HASH_LENGTH), the type bit maps (may be empty: an empty non-terminal).
         * NSEC3PARAM (RFC 5155 4.2): the same 5 octets and the salt, nothing after it.  As BIND 9.20 fromwire_nsec3() / fromwire_nsec3param() (FORMERR) */
        if (len < 5) { w = "NSEC3 RDATA is shorter than its fixed fields (RFC 5155 3.2, 4.2)"; break; }
        size_t p = 5 + (size_t)rd[4];
        if (p > len) { w = "NSEC3 salt runs past the end of the RDATA (RFC 5155 3.2)"; break; }
        if (type == 51) {
            if (p != len) w = "NSEC3PARAM has octets after its salt (RFC 5155 4.2)";
            break;
        }
        if (p == len) { w = "NSEC3 has no hash length (RFC 5155 3.2)"; break; }
        const size_t hl = rd[p++];
        if ((rd[0] == 1 && hl != 20) || hl < 1 || hl > 39) { w = "NSEC3 next hashed owner name has a length its hash algorithm cannot have (RFC 5155 3.1.6)"; break; }
        if (len - p < hl) { w = "NSEC3 next hashed owner name runs past the end of the RDATA (RFC 5155 3.2)"; break; }
        w = rdata_type_map(rd + p + hl, len - p - hl, true);
        break;
    }
    case 43: case 59: case 32768: case 32769: {
        /* DS, CDS (RFC 7344 3.1), TA, DLV (RFC 4431 2): key tag 2, algorithm 1, digest type 1, the digest (RFC 4034 5.1).
         * The digest of a known type has its size: SHA-1 20 (RFC 4034 5.1.4), SHA-256 32 (RFC 4509 2), SHA-384 48
         * (RFC 6605 5); another digest type (GOST, RFC 5933, and unassigned ones) takes any non-empty digest, as BIND 9.20
         * generic_fromwire_ds() */
        if (len < 5) { w = "DS RDATA is shorter than its fixed fields and one octet of digest (RFC 4034 5.1)"; f = DNS_RDF_DS_DIGEST; break; }
        size_t want = rd[3] == 1 ? 20 : rd[3] == 2 ? 32 : rd[3] == 4 ? 48 : 0;
        if (want && len - 4 != want) { w = "DS digest does not have the size of its digest type (RFC 4034 5.1.4, RFC 4509 2, RFC 6605 5)"; f = DNS_RDF_DS_DIGEST; }
        break;
    }
    case 44: {   /* SSHFP: algorithm 1, fingerprint type 1, the fingerprint: SHA-1 20 octets (RFC 4255 3.1.3), SHA-256 32 (RFC 6594 5) */
        if (len < 2) { w = "SSHFP RDATA is shorter than its algorithm and fingerprint type (RFC 4255 3.1)"; f = DNS_RDF_SSHFP_FP; break; }
        size_t want = rd[1] == 1 ? 20 : rd[1] == 2 ? 32 : 0;
        if (want && len - 2 != want) { w = "SSHFP fingerprint does not have the size of its type (RFC 4255 3.1.3, RFC 6594 5)"; f = DNS_RDF_SSHFP_FP; }
        break;
    }
    case 52: case 53: {
        /* TLSA, SMIMEA (RFC 8162 2): usage, selector, matching type, then the data (RFC 6698 2.1), at least one octet.  The size of the hash of
         * matching type 1 (32) and 2 (64, RFC 6698 2.1.3) is not checked here: BIND 9.20 generic_fromwire_tlsa() / generic_fromtext_tlsa() take 4
         * octets and any data, so a zone with such a TLSA loads (karicheck warns: dns_tlsa_data_size_ok()) */
        if (len < 4) w = "TLSA RDATA is shorter than its three fields and one octet of data (RFC 6698 2.1)";
        break;
    }
    case 257: {  /* CAA: flags 1, tag length 1, the tag (at least 1 octet, letters and digits), the value (RFC 8659 4.1) */
        f = DNS_RDF_CAA_TAG;
        if (len < 2 || rd[1] == 0) { w = "CAA tag is empty (RFC 8659 4.1: the tag length MUST be at least 1)"; break; }
        if ((size_t)rd[1] > len - 2) { w = "CAA tag runs past the end of the RDATA (RFC 8659 4.1)"; break; }
        for (size_t i = 0; i < rd[1]; i++) {
            uint8_t c = rd[2 + i];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) {
                w = "CAA tag has a character other than a letter or a digit (RFC 8659 4.1)";
                break;
            }
        }
        break;
    }
    case 38: {   /* A6: the prefix length (0-128), the address suffix of 16 - prefix / 8 octets whose bits inside the prefix are 0, then the prefix
                  * name, uncompressed (none for a prefix of 0): RFC 2874 3.1.1, as BIND 9.20 fromwire_in_a6() refuses it (RANGE, FORMERR) */
        if (len < 1) { w = "A6 RDATA is empty (RFC 2874 3.1.1)"; break; }
        if (rd[0] > 128) { w = "A6 prefix length is above 128 (RFC 2874 3.1.1)"; break; }
        size_t p = 1;
        if (rd[0] != 128) {
            const size_t oct = 16 - (size_t)rd[0] / 8;
            if (len - 1 < oct) { w = "A6 address suffix is cut short (RFC 2874 3.1.1)"; break; }
            if (rd[1] & (uint8_t)~(0xFFu >> (rd[0] % 8))) { w = "A6 address suffix has bits set inside the prefix (RFC 2874 3.1.1)"; break; }
            p += oct;
        }
        if (rd[0] == 0) {
            if (p != len) w = "A6 of prefix length 0 has octets after its address (RFC 2874 3.1.1)";
            break;
        }
        w = rdata_plain_name(rd, len, &p);
        if (!w && p != len) w = "A6 RDATA has octets after its prefix name (RFC 2874 3.1.1)";
        break;
    }
    case 37:     /* CERT: type 2, key tag 2, algorithm 1, then the certificate (RFC 4398 2), at least one octet as BIND 9.20 fromwire_cert() */
        if (len < 6) w = "CERT RDATA is shorter than its fixed fields and one octet of certificate (RFC 4398 2)";
        break;
    case 256:    /* URI: priority 2, weight 2, the target, not empty (RFC 7553 4.5: "MUST NOT be an empty string"; BIND 9.20 fromwire_uri()) */
        if (len < 5) w = "URI RDATA is shorter than its priority, weight and a target of one octet (RFC 7553 4.5)";
        break;
    case 34:     /* ATMA: format 1, the address (ATM Name System 2.2): of format 1 (E.164) only decimal digits, as BIND 9.20 fromwire_in_atma() (FORMERR) */
        if (len < 2) { w = "ATMA RDATA is shorter than its format and one octet of address (ATM Name System 2.2)"; break; }
        if (rd[0] == 1)
            for (size_t i = 1; i < len; i++)
                if (rd[i] < '0' || rd[i] > '9') { w = "ATMA E.164 address has a character that is not a decimal digit (ATM Name System 2.2)"; break; }
        break;
    case 40:     /* SINK: meaning 1, coding 1, subcoding 1, the data (draft-eastlake-kitchen-sink-02 2), as BIND 9.20 fromwire_sink() */
        if (len < 3) w = "SINK RDATA is shorter than its meaning, coding and subcoding";
        break;
    case 259:    /* DOA: enterprise 4, type 4, location 1, the media type (a <character-string>), the data (draft-durand-doa-over-dns-03 3.1), as BIND 9.20
                  * fromwire_doa() */
        if (len < 10) w = "DOA RDATA is shorter than its fixed fields and the length of its media type";
        else if (rd[9] > len - 10) w = "DOA media type runs past the end of the RDATA";
        break;
    case 22: case 31: case 32: case 49: case 61: case 67: case 68:
        /* NSAP (RFC 1706 5), EID, NIMLOC, DHCID (RFC 4701 3), OPENPGPKEY (RFC 7929 2.1), HHIT, BRID (RFC 9886): not empty, as BIND 9.20 fromwire */
        if (len == 0) w = "RDATA of this type may not be empty";
        break;
    case 30: {   /* NXT (RFC 2535 5.2): the next name (a pointer in a message: the decoder follows it), the type bit map of the types 1-127: no bit 0,
                  * at most 16 octets, no last octet of 0, as BIND 9.20 fromwire_nxt() (bad bitmap) */
        size_t p = 0;
        if (dns_wire_name_bind(rd, len, &p, NULL, true) != DNS_BW_OK) { w = "NXT next domain name does not end inside the RDATA (RFC 2535 5.2)"; break; }
        if (p < len && ((rd[p] & 0x80) || len - p > 16 || rd[len - 1] == 0)) w = "NXT type bit map is not one of the types 1-127 without trailing zero octets (RFC 2535 5.2)";
        break;
    }
    case 35: {   /* NAPTR (RFC 3403 4.1): order 2, preference 2, flags, services, regexp (three <character-string>s), the replacement, an uncompressed name;
                  * the regexp as BIND 9.20 txt_valid_regex() (syntax error): dns_naptr_regexp_ok() */
        size_t p = 4;
        if (len < 4) { w = "NAPTR RDATA is shorter than its order and preference (RFC 3403 4.1)"; break; }
        for (int k = 0; k < 3 && !w; k++) {
            if (p >= len || len - p - 1 < rd[p]) { w = "NAPTR <character-string> runs past the end of the RDATA (RFC 3403 4.1)"; break; }
            if (k == 2 && !dns_naptr_regexp_ok(rd + p)) w = "NAPTR regexp is not \"delim ERE delim replacement delim flags\" with a valid ERE (RFC 3403 4.1; BIND 9.20: syntax error)";
            p += 1 + (size_t)rd[p];
        }
        if (w) break;
        w = rdata_plain_name(rd, len, &p);
        if (!w && p != len) w = "NAPTR RDATA has octets after its replacement (RFC 3403 4.1)";
        break;
    }
    case 62:     /* CSYNC: SOA serial 4, flags 2, the type bit map (RFC 7477 2.1.1) */
        if (len < 6) w = "CSYNC RDATA is shorter than its serial and flags (RFC 7477 2.1.1)";
        else w = rdata_type_map(rd + 6, len - 6, true);
        break;
    case 63: {   /* ZONEMD: serial 4, scheme 1, hash algorithm 1, the digest: at least 12 octets (RFC 8976 2.2.4); SHA384 48,
                  * SHA512 64 (RFC 8976 2.2.3) */
        if (len < 6 + 12) { w = "ZONEMD digest is shorter than 12 octets (RFC 8976 2.2.4)"; f = DNS_RDF_ZONEMD_DIGEST; break; }
        size_t want = rd[5] == 1 ? 48 : rd[5] == 2 ? 64 : 0;   /* (as BIND 9.20 fromwire_zonemd() / fromtext_zonemd(): by the hash algorithm whatever the scheme) */
        if (want && len - 6 != want) { w = "ZONEMD digest does not have the size of its hash algorithm (RFC 8976 2.2.3)"; f = DNS_RDF_ZONEMD_DIGEST; }
        break;
    }
    case 42: {   /* APL: items of ADDRESSFAMILY 2, PREFIX 1, N + AFDLENGTH 1, AFDPART (RFC 3123 4).  Family 1: PREFIX 0-32, AFDPART 0-4
                  * octets; family 2: PREFIX 0-128, 0-16 octets; "MUST NOT include trailing zero octets in the AFDPART" (4.1, 4.2).
                  * Another family: its AFDPART is taken as it is (RFC 3123 7 leaves it to the application) */
        for (size_t p = 0; p < len && !w;) {
            if (len - p < 4) { w = "APL item is shorter than its fixed fields (RFC 3123 4)"; break; }
            uint16_t fam = (uint16_t)((rd[p] << 8) | rd[p + 1]);
            uint8_t prefix = rd[p + 2];
            size_t afd = rd[p + 3] & 0x7F;
            p += 4;
            if (len - p < afd) { w = "APL AFDPART runs past the end of the RDATA (RFC 3123 4)"; break; }
            if ((fam == 1 && (prefix > 32 || afd > 4)) || (fam == 2 && (prefix > 128 || afd > 16)))
                w = "APL prefix or AFDLENGTH out of range for the address family (RFC 3123 4.1, 4.2)";
            else if ((fam == 1 || fam == 2) && afd > 0 && rd[p + afd - 1] == 0)
                w = "APL AFDPART ends in a zero octet (RFC 3123 4.1, 4.2: MUST NOT)";
            p += afd;
        }
        break;
    }
    case 45: {   /* IPSECKEY: precedence 1, gateway type 1, algorithm 1, the gateway (type 0 none, 1 IPv4, 2 IPv6, 3 an uncompressed
                  * name: RFC 4025 2.3, 2.5), the public key, at least one octet; another gateway type is "not implemented" (BIND 9.20 fromwire_ipseckey()
                  * and fromtext_ipseckey(), which take a gateway type of 0-3 only) */
        if (len < 3) { w = "IPSECKEY RDATA is shorter than its fixed fields (RFC 4025 2)"; break; }
        size_t p = 3;
        if (rd[1] > 3) { w = "IPSECKEY gateway type is not 0-3 (RFC 4025 2.3; BIND 9.20: not implemented)"; break; }
        if (rd[1] == 1) p += 4;
        else if (rd[1] == 2) p += 16;
        else if (rd[1] == 3 && (w = rdata_plain_name(rd, len, &p)) != NULL) break;
        if (len <= p) w = "IPSECKEY gateway is cut short, or it has no public key (RFC 4025 2.5, 2.6; BIND 9.20: unexpected end of input)";
        break;
    }
    case 55: {   /* HIP: HIT length 1, PK algorithm 1, PK length 2, the HIT, the public key (both REQUIRED, RFC 8005 5), then rendezvous
                  * servers: uncompressed names ("MUST NOT be compressed", 5.6) that fill the RDATA */
        if (len < 4) { w = "HIP RDATA is shorter than its fixed fields (RFC 8005 5)"; break; }
        size_t hit = rd[0], pk = (size_t)((rd[2] << 8) | rd[3]);
        if (hit == 0 || pk == 0) { w = "HIP HIT or public key is empty (RFC 8005 5: REQUIRED)"; break; }
        if (len - 4 < hit + pk) { w = "HIP HIT or public key runs past the end of the RDATA (RFC 8005 5)"; break; }
        for (size_t p = 4 + hit + pk; p < len && !w;) w = rdata_plain_name(rd, len, &p);
        break;
    }
    case 58: {   /* TALINK: two uncompressed names, the previous and the next (draft-ietf-dnsop-dnssec-trust-history-02 3, expired) */
        size_t p = 0;
        w = rdata_plain_name(rd, len, &p);
        if (!w) w = rdata_plain_name(rd, len, &p);
        if (!w && p != len) w = "TALINK RDATA has octets after its two names";
        break;
    }
    case 64: case 65: {   /* SVCB, HTTPS (RFC 9460 2.2) */
        size_t p = 2;
        if (len < 3) { w = "SVCB RDATA is shorter than its priority and target (RFC 9460 2.2)"; break; }
        w = rdata_plain_name(rd, len, &p);
        if (!w) w = svcb_params_check(rd + p, len - p, false);
        if (w) f = DNS_RDF_SVCB_PARAMS;
        break;
    }
    case 66: {   /* DSYNC: RRtype 2, scheme 1, port 2, the target, an uncompressed name (RFC 9859 2.1) */
        if (len < 6) { w = "DSYNC RDATA is shorter than its fixed fields (RFC 9859 2.1)"; break; }
        size_t p = 5;
        w = rdata_plain_name(rd, len, &p);
        if (!w && p != len) w = "DSYNC RDATA has octets after its target (RFC 9859 2.1)";
        break;
    }
    case 260: {  /* AMTRELAY: precedence 1, D + type 1, the relay (type 0 none, 1 IPv4 4, 2 IPv6 16, 3 an uncompressed name: RFC 8777
                  * 4.2.3, 4.2.4).  Another type is taken as it is (receivers SHOULD NOT use it, 4.2.3) */
        if (len < 2) { w = "AMTRELAY RDATA is shorter than its fixed fields (RFC 8777 4.2)"; break; }
        unsigned t = rd[1] & 0x7F;
        size_t p = 2;
        if (t == 0 && len != 2) w = "AMTRELAY of type 0 has a relay (RFC 8777 4.2.4)";
        else if (t == 1 && len != 2 + 4) w = "AMTRELAY IPv4 relay is not 4 octets (RFC 8777 4.2.4)";
        else if (t == 2 && len != 2 + 16) w = "AMTRELAY IPv6 relay is not 16 octets (RFC 8777 4.2.4)";
        else if (t == 3) {
            w = rdata_plain_name(rd, len, &p);
            if (!w && p != len) w = "AMTRELAY RDATA has octets after its relay name (RFC 8777 4.2.4)";
        }
        break;
    }
    default:
        break;
    }
out:
    if (why) *why = w;
    return w ? f : DNS_RDF_OK;
}

/* D15-2.  RFC 3597 §5: "\# <length> <hex>" is only another way to write the RDATA, and a known type written that way is processed as the known type afterwards (RFC 3597 5; the RFC does not say
 * "invalid RDATA is an error" outright, but type-specific processing needs valid RDATA), so the RDATA of a type the server
 * knows must be valid for that type.  The test is the decoder a secondary applies to the same bytes
 * (parse_resource_record), plus two things that decoder is lenient about:
 *   - a compressed name: RFC 3597 §4 (and RFC 1035 §4.1.4: a pointer needs the message it points into);
 *   - bytes the text form cannot hold (trailing octets after the names, a pointer that expands to a name of another
 *     length): the decoded record, written back without compression, must be the same octets (names compared
 *     case-insensitively, RFC 4034 §6.2). */
const char *dns_generic_rdata_check(uint16_t type, const uint8_t *rd, size_t len) {
    if (len > 65535) return "RDATA is longer than 65535 octets";
    /* The decoder below refuses these too (parse_resource_record()); tested first for the clearer reason. */
    const char *sw = NULL;
    if (dns_rdata_structure_check(type, rd, len, &sw) != DNS_RDF_OK) return sw;
    const dns_rdata_name_layout_t *lay = dns_rdata_name_layout(type);
    if (lay) {
        size_t p = lay->skip;
        if (p > len) return "RDATA is shorter than the fixed part of this type";
        for (unsigned n = 0; n < lay->nnames; n++) {
            const char *nw = rdata_plain_name(rd, len, &p);
            if (nw) return nw;
        }
    }
    uint8_t *pkt = malloc(11 + len);
    uint8_t *back = malloc(65535);
    uint8_t *want = malloc(len ? len : 1);
    const char *why = NULL;
    zone_arena_t a;
    zone_arena_init(&a);
    if (!pkt || !back || !want) {
        why = "out of memory";
        goto done;
    }
    pkt[0] = 0;                                   /* owner: the root */
    pkt[1] = (uint8_t)(type >> 8); pkt[2] = (uint8_t)type;
    pkt[3] = 0; pkt[4] = 1;                       /* CLASS IN */
    pkt[5] = pkt[6] = pkt[7] = pkt[8] = 0;        /* TTL */
    pkt[9] = (uint8_t)(len >> 8); pkt[10] = (uint8_t)len;
    if (len) memcpy(pkt + 11, rd, len);
    dns_record_t rec;
    memset(&rec, 0, sizeof(rec));
    size_t off = 0;
    uint16_t t;
    if (parse_resource_record_flat(pkt, 11 + len, &off, &a, &rec, &t) != 0 || off != 11 + len) {
        why = "RDATA is not valid for this record type: it is malformed or has trailing octets (RFC 3597 5)";
    } else if (rec.generic_data == NULL) {      /* decoded into text fields: write it back */
        long n = dns_record_canonical_rdata(&rec, back, 65535);
        if (len) memcpy(want, rd, len);
        dns_canonical_downcase_rdata(type, want, len);
        if (n < 0 || (size_t)n != len || (len && memcmp(back, want, len) != 0))
            why = "RDATA is not valid for this record type: it has trailing octets or a compressed name (RFC 3597 5)";
    }
done:
    zone_arena_destroy(&a);
    free(pkt);
    free(back);
    free(want);
    return why;
}

static int generic_hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* RFC 3597 5.  tok[0] is "\#" (or "#": the zone parser's unescaping leaves that), tok[1] the decimal length, tok[2..]
 * the hex digits, split into any number of tokens.  One implementation for the zone parser and for dag's UPDATE
 * operands.  The length must equal the number of octets; a fixed-size type must have its size; RDATA the type
 * does not accept is refused (dns_generic_rdata_check()). */
const char *dns_generic_rdata_parse(uint16_t type, char *const *tok, int ntok, uint8_t *out, size_t out_cap, size_t *outlen) {
    if (ntok < 2 || !tok[0] || !tok[1] || (strcmp(tok[0], "\\#") != 0 && strcmp(tok[0], "#") != 0))
        return "Generic RDATA (\\#) is malformed";
    size_t len_tok_len = strlen(tok[1]);
    if (len_tok_len == 0 || len_tok_len > 5 || strspn(tok[1], "0123456789") != len_tok_len)
        return "Generic RDATA length (\\#) is not a decimal number";
    long declared = atol(tok[1]);
    if (declared < 0 || declared > 65535) return "Generic RDATA length (\\#) out of range (0-65535)";
    if ((size_t)declared > out_cap) return "Generic RDATA (\\#) is longer than the buffer for it";
    size_t nibbles = 0;
    for (int j = 2; j < ntok; j++) {
        for (const char *h = tok[j]; *h; h++) {
            if (generic_hex_val(*h) < 0) return "Generic RDATA (\\#) contains a non-hexadecimal character";
            nibbles++;
        }
    }
    if ((nibbles & 1) != 0) return "Generic RDATA (\\#) has an odd number of hex digits";
    if (nibbles / 2 != (size_t)declared) return "Generic RDATA (\\#) length does not match the declared length";
    size_t b = 0;
    int high = -1;
    for (int j = 2; j < ntok; j++) {
        for (const char *h = tok[j]; *h; h++) {
            int v = generic_hex_val(*h);
            if (high < 0) high = v;
            else { out[b++] = (uint8_t)((high << 4) | v); high = -1; }
        }
    }
    /* D15-2, RFC 3597 5: the RDATA must be valid for the type ("PTR \# 0", "NS \# 3 010203" are not). */
    const char *why = dns_generic_rdata_check(type, out, b);
    if (why) return why;
    *outlen = b;
    return NULL;
}

int dns_record_dup_rdata(zone_arena_t *arena, dns_record_t *rec) {
    if (rec->rdata_count <= 0) { rec->rdata = NULL; return 0; }
    size_t bytes = (size_t)rec->rdata_count * sizeof(char *);
    char **dup = arena_alloc(arena, bytes);
    if (!dup) { rec->rdata = NULL; rec->rdata_count = 0; return -1; }
    memcpy(dup, rec->rdata, bytes);
    rec->rdata = dup;
    return 0;
}

// ============================================================================
// TSIG ヘルパー
// ============================================================================

/* TSIG の MAC 計算の入力 (RFC 8945 §4.3.3) を並べる作業領域の大きさ。呼び出しごとにスタックに置く
 * (thread stack は 2 MB)。_Thread_local にしていた頃は、短命な AXFR ワーカーが終わった後に libthr が
 * TLS ブロックを次のスレッドへ使い回し、ThreadSanitizer が実在しない競合を報告していた。
 * これを超える入力は malloc する (hot path の通常の応答は収まる)。 */
#define TSIG_PRE_MAC_STACK 68000

int const_time_memcmp(const void *a, const void *b, size_t len) {
    return CRYPTO_memcmp(a, b, len) == 0 ? 0 : 1; /* review dns_wire.h [9]: OpenSSL's compare instead of a hand-written one */
}

static int parse_label(const char *name, uint8_t *label_out, const char **next_p) {
    int len = 0;
    const char *p = name;
    while (*p) {
        if (*p == '\\') {
            p++;
            if (!*p) return -1; // dangling backslash
            // RFC 1035 §5.1: 000-255 の 3 桁 10 進数
            if (isdigit((unsigned char)*p) && isdigit((unsigned char)*(p + 1)) && isdigit((unsigned char)*(p + 2))) {
                int val = (*p - '0') * 100 + (*(p + 1) - '0') * 10 + (*(p + 2) - '0');
                if (val > 255) return -1;
                if (len >= 63) return -1;
                label_out[len++] = (uint8_t)val;
                p += 3;
            } else {
                if (len >= 63) return -1;
                label_out[len++] = (uint8_t)*p++;
            }
        } else if (*p == '.') {
            p++;
            *next_p = p;
            return len;
        } else {
            if (len >= 63) return -1;
            label_out[len++] = (uint8_t)*p++;
        }
    }
    *next_p = NULL;
    return len;
}

long write_uncompressed_name_ext(uint8_t *buf, size_t offset, size_t max_len, const char *name, bool downcase) {
    size_t w_len = 0;
    const char *p = name;
    uint8_t label[64];
    while (p) {
        const char *next_p = NULL;
        int len = parse_label(p, label, &next_p);
        if (len < 0) return -1;
        if (len == 0 && next_p && !(p == name && !*next_p)) return -1;   /* an empty label ("a..b", ".a") is no name; only "." is the root */
        if (len > 0) {
            if (offset + w_len + len + 1 > max_len) return -1;
            buf[offset + w_len++] = (uint8_t)len;
            for (int i = 0; i < len; i++) {
                if (downcase) {
                    buf[offset + w_len++] = (label[i] >= 'A' && label[i] <= 'Z') ? (label[i] | 0x20) : label[i];
                } else {
                    buf[offset + w_len++] = label[i];
                }
            }
        }
        p = next_p;
    }
    if (offset + w_len + 1 > max_len) return -1;
    buf[offset + w_len++] = 0;
    if (w_len > 255) return -1; // RFC 1035 §2.3.4: 名前は 255 オクテット以下
    return (long)w_len;
}

long write_uncompressed_name(uint8_t *buf, size_t offset, size_t max_len, const char *name) {
    return write_uncompressed_name_ext(buf, offset, max_len, name, true);
}

/* X-38: WKS のポート名 (RFC 1035 §3.4.2 "both ports and protocols are expressed using mnemonics or decimal
 * numbers")。BIND は getservbyname() で引くが、ゾーンは Capsicum の中で読むので /etc/services は開けない
 * (Backend のサンドボックス則: 新規 open をしない)。IANA の登録名 (FreeBSD の /etc/services と同じ) の主なものを固定表で持つ。
 * proto が 0 の行は TCP と UDP の両方、それ以外はその番号のプロトコルだけ。 */
static const struct { const char *name; uint16_t port; uint8_t proto; } wks_services[] = {
    { "tcpmux", 1, 0 },       { "echo", 7, 0 },          { "discard", 9, 0 },      { "systat", 11, 0 },
    { "daytime", 13, 0 },     { "netstat", 15, 0 },      { "qotd", 17, 0 },        { "chargen", 19, 0 },
    { "ftp-data", 20, 0 },    { "ftp", 21, 0 },          { "ssh", 22, 0 },         { "telnet", 23, 0 },
    { "smtp", 25, 0 },        { "time", 37, 0 },         { "rlp", 39, 0 },         { "nameserver", 42, 0 },
    { "whois", 43, 0 },       { "nicname", 43, 0 },      { "tacacs", 49, 0 },      { "domain", 53, 0 },
    { "bootps", 67, 0 },      { "bootpc", 68, 0 },       { "tftp", 69, 0 },        { "gopher", 70, 0 },
    { "finger", 79, 0 },      { "http", 80, 0 },         { "www", 80, 0 },         { "kerberos", 88, 0 },
    { "supdup", 95, 0 },      { "hostname", 101, 0 },    { "iso-tsap", 102, 0 },   { "csnet-ns", 105, 0 },
    { "rtelnet", 107, 0 },    { "pop2", 109, 0 },        { "pop3", 110, 0 },       { "sunrpc", 111, 0 },
    { "auth", 113, 0 },       { "sftp", 115, 0 },        { "uucp-path", 117, 0 },  { "nntp", 119, 0 },
    { "ntp", 123, 0 },        { "netbios-ns", 137, 0 },  { "netbios-dgm", 138, 0 },{ "netbios-ssn", 139, 0 },
    { "imap", 143, 0 },       { "snmp", 161, 0 },        { "snmp-trap", 162, 0 },  { "bgp", 179, 0 },
    { "irc", 194, 0 },        { "ldap", 389, 0 },        { "https", 443, 0 },      { "submissions", 465, 0 },
    { "exec", 512, 6 },       { "biff", 512, 17 },       { "login", 513, 6 },      { "who", 513, 17 },
    { "shell", 514, 6 },      { "syslog", 514, 17 },     { "printer", 515, 0 },    { "talk", 517, 0 },
    { "ntalk", 518, 0 },      { "route", 520, 0 },       { "timed", 525, 0 },      { "uucp", 540, 0 },
    { "klogin", 543, 0 },     { "kshell", 544, 0 },      { "submission", 587, 0 }, { "ldaps", 636, 0 },
    { "rsync", 873, 0 },      { "ftps-data", 989, 0 },   { "ftps", 990, 0 },       { "telnets", 992, 0 },
    { "imaps", 993, 0 },      { "pop3s", 995, 0 },
};

bool dns_wks_port_from_text(const char *s, uint8_t proto, uint16_t *out) {
    if (parse_u16(s, out)) return true;
    if (!s) return false;
    for (size_t i = 0; i < sizeof(wks_services) / sizeof(wks_services[0]); i++) {
        if ((wks_services[i].proto == 0 ? (proto == 6 || proto == 17) : wks_services[i].proto == proto) &&
            strcasecmp(wks_services[i].name, s) == 0) {
            if (out) *out = wks_services[i].port;
            return true;
        }
    }
    return false;
}

/* 非圧縮のワイヤ形式の名前を小文字にし、その長さを返す (壊れていれば 0) */
static size_t downcase_wire_name(uint8_t *p, size_t avail) {
    size_t i = 0;
    while (i < avail) {
        uint8_t l = p[i];
        if (l == 0) return i + 1;
        if (l > 63 || i + 1 + l > avail) return 0;
        for (size_t k = i + 1; k <= i + l; k++) {
            if (p[k] >= 'A' && p[k] <= 'Z') p[k] |= 0x20;
        }
        i += 1 + (size_t)l;
    }
    return 0;
}

/* RFC 4034 §6.2 item 3 の型 (RFC 6840 §5.1 で NSEC を除く。HINFO は名前を含まない) は、正規形で RDATA 内の
 * ドメイン名も小文字にする。一覧に無い型の名前はそのまま (RFC 3597 §7)。
 * serialize_dns_record() はキャッシュ済みの NS/CNAME/PTR/DNAME/MX/SOA の名前を元の大文字小文字のまま書くので、
 * 正規形が要る呼び出し側 (ZONEMD、UPDATE の RR 比較) はこれで小文字にする。rd は非圧縮の RDATA。
 * 型の一覧と名前の位置は g_rdata_name_layout (DNS_RDN_DOWNCASE) */
void dns_canonical_downcase_rdata(uint16_t type, uint8_t *rd, size_t len) {
    const dns_rdata_name_layout_t *row = dns_rdata_name_row(type);
    if (!row || !(row->flags & DNS_RDN_DOWNCASE)) return;
    size_t p = dns_rdata_names_off(row, rd, len);
    for (unsigned k = 0; k < row->nnames && p < len; k++) {
        size_t n = downcase_wire_name(rd + p, len - p);
        if (n == 0) break;   /* a broken name: what follows it cannot be found */
        p += n;
    }
}

/* R5-A: see dns_wire.h for the flags and the RFC text behind each of them; sorted by type (dns_rdata_name_row() bisects).
 * COMPRESS mirrors the comp_ctx calls in serialize_dns_record(): NS MD MF CNAME MB MG MR PTR (case 2..12 there), MX, SOA and MINFO.
 * Unit test tests/test_zone_image.c checks the table against serialize_dns_record() for every RR of tests/zones/ and the fuzz harness
 * does it for arbitrary input; tests/test_wire_helpers.c checks the flags of every type against the RFC matrix. */
#define RDN_WK (DNS_RDN_COMPRESS | DNS_RDN_DECOMPRESS | DNS_RDN_DOWNCASE | DNS_RDN_BIND_WIRE)   /* RFC 1035 "well-known" with names */
static const dns_rdata_name_layout_t g_rdata_name_layout[] = {
    { 2, 0, 1, 0, RDN_WK },   { 3, 0, 1, 0, RDN_WK },   { 4, 0, 1, 0, RDN_WK },   { 5, 0, 1, 0, RDN_WK },    /* NS MD MF CNAME */
    { 6, 0, 2, 20, RDN_WK },                                                                                 /* SOA: MNAME RNAME, then 20 octets */
    { 7, 0, 1, 0, RDN_WK },   { 8, 0, 1, 0, RDN_WK },   { 9, 0, 1, 0, RDN_WK },                              /* MB MG MR */
    { 12, 0, 1, 0, RDN_WK },                                                                                 /* PTR */
    { 14, 0, 2, 0, RDN_WK },                                                                                 /* MINFO */
    { 15, 2, 1, 0, RDN_WK },                                                                                 /* MX: PREFERENCE, EXCHANGE */
    { 17, 0, 2, 0, DNS_RDN_DECOMPRESS | DNS_RDN_DOWNCASE | DNS_RDN_BIND_WIRE },                             /* RP */
    { 18, 2, 1, 0, DNS_RDN_DECOMPRESS | DNS_RDN_DOWNCASE | DNS_RDN_BIND_WIRE },                             /* AFSDB */
    { 21, 2, 1, 0, DNS_RDN_DECOMPRESS | DNS_RDN_DOWNCASE | DNS_RDN_BIND_WIRE },                             /* RT */
    { 23, 0, 1, 0, 0 },                                                                                      /* NSAP-PTR: no case folding in RFC 4034 §6.2 */
    { 24, 18, 1, 0, DNS_RDN_DECOMPRESS | DNS_RDN_DOWNCASE },                                                 /* SIG: Signer's Name */
    { 26, 2, 2, 0, DNS_RDN_DECOMPRESS | DNS_RDN_DOWNCASE },                                                  /* PX: MAP822 MAPX400 */
    { 30, 0, 1, 0, DNS_RDN_DECOMPRESS | DNS_RDN_DOWNCASE },                                                  /* NXT: next domain name */
    { 33, 6, 1, 0, DNS_RDN_DECOMPRESS | DNS_RDN_DOWNCASE | DNS_RDN_BIND_WIRE },                             /* SRV: target (RFC 2782: not compressed on send) */
    { 35, 0, 1, 0, DNS_RDN_DECOMPRESS | DNS_RDN_DOWNCASE | DNS_RDN_VARIABLE },                              /* NAPTR: 4 + 3 character-strings, replacement */
    { 36, 2, 1, 0, DNS_RDN_DOWNCASE | DNS_RDN_BIND_WIRE },                                                   /* KX */
    { 38, 0, 1, 0, DNS_RDN_DOWNCASE | DNS_RDN_VARIABLE },                                                    /* A6: prefix len, suffix, prefix name */
    { 39, 0, 1, 0, DNS_RDN_DOWNCASE | DNS_RDN_BIND_WIRE },                                                   /* DNAME */
    { 46, 18, 1, 0, DNS_RDN_DOWNCASE },                                                                      /* RRSIG: Signer's Name (RFC 6840 §5.1: lowered) */
    { 47, 0, 1, 0, 0 },                                                                                      /* NSEC: next domain name (RFC 6840 §5.1: NOT lowered) */
    { 107, 2, 1, 0, 0 },                                                                                     /* LP (RFC 6742): FQDN, kept as written */
};

const dns_rdata_name_layout_t *dns_rdata_name_row(uint16_t type) {
    size_t lo = 0, hi = sizeof(g_rdata_name_layout) / sizeof(g_rdata_name_layout[0]);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_rdata_name_layout[mid].type == type) return &g_rdata_name_layout[mid];
        if (g_rdata_name_layout[mid].type < type) lo = mid + 1;
        else hi = mid;
    }
    return NULL;
}

const dns_rdata_name_layout_t *dns_rdata_name_layout(uint16_t type) {
    const dns_rdata_name_layout_t *row = dns_rdata_name_row(type);
    return (row && !(row->flags & DNS_RDN_VARIABLE)) ? row : NULL;
}

size_t dns_rdata_names_off(const dns_rdata_name_layout_t *row, const uint8_t *rd, size_t len) {
    if (!(row->flags & DNS_RDN_VARIABLE)) return row->skip;
    if (row->type == 35) {   /* NAPTR (RFC 3403 §4.1): ORDER, PREFERENCE, then FLAGS, SERVICES, REGEXP as <character-string>s, REPLACEMENT */
        size_t off = 4;
        for (int s = 0; s < 3; s++) {
            if (off >= len) return (size_t)-1;
            off += 1 + (size_t)rd[off];
        }
        return off;
    }
    if (row->type == 38) {   /* A6 (RFC 2874 §3.1.1): prefix len, ceil((128 - prefix len) / 8) octets of suffix, prefix name; a prefix len of 0 has no name */
        if (len == 0 || rd[0] == 0 || rd[0] > 128) return (size_t)-1;
        return 1 + (size_t)(128 - rd[0] + 7) / 8;
    }
    return (size_t)-1;
}

long dns_record_canonical_rdata(const dns_record_t *rec, uint8_t *buf, size_t cap) {
    /* 所有者名をルートにして RR 全体を書き、固定部 (名前 1 + TYPE/CLASS/TTL/RDLENGTH 10) の後ろを使う */
    uint16_t len = 0;
    if (cap > 65535) cap = 65535;
    if (serialize_dns_record(buf, cap, &len, rec, NULL, ".", 0xFFFFFFFF) != 0) return -1;
    if (len < 11 || buf[0] != 0) return -1;
    size_t rdlen = ((size_t)buf[9] << 8) | buf[10];
    if (11 + rdlen != len) return -1;
    memmove(buf, buf + 11, rdlen);
    dns_canonical_downcase_rdata(rec->type_code, buf, rdlen);
    return (long)rdlen;
}

size_t dns_label_to_text(const uint8_t *label, size_t len, char *out, size_t cap) {
    size_t w = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = label[i];
        if (c == '.' || c == '\\') {
            if (w + 2 > cap) return (size_t)-1;
            out[w++] = '\\';
            out[w++] = (char)c;
        } else if (c < 0x21 || c >= 0x7F) {
            // RFC 4343 §2.1: 0x21-0x7E の外は \DDD (10 進 3 桁)
            if (w + 4 > cap) return (size_t)-1;
            out[w++] = '\\';
            out[w++] = (char)('0' + c / 100);
            out[w++] = (char)('0' + (c / 10) % 10);
            out[w++] = (char)('0' + c % 10);
        } else {
            if (w + 1 > cap) return (size_t)-1;
            out[w++] = (char)c;
        }
    }
    return w;
}

size_t dns_name_normalize(const char *in, char *out, size_t cap) {
    if (!in || !out || cap < 2) return (size_t)-1;
    if (in[0] == '\0' || strcmp(in, ".") == 0) {
        size_t n = (in[0] == '\0') ? 0 : 1;
        memcpy(out, ".", n);
        out[n] = '\0';
        return n;
    }
    size_t w = 0, wire_len = 1; // 終端のルートラベル分
    const char *p = in;
    uint8_t label[64];
    while (p && *p) {
        const char *next_p = NULL;
        int len = parse_label(p, label, &next_p);
        if (len <= 0) return (size_t)-1; // 不正なエスケープ / 63 オクテット超 / 空ラベル ("a..b", ".a")
        wire_len += (size_t)len + 1;
        if (wire_len > 255) return (size_t)-1;
        if (w > 0) {
            if (w + 1 >= cap) return (size_t)-1;
            out[w++] = '.';
        }
        size_t n = dns_label_to_text(label, (size_t)len, out + w, cap - w - 1);
        if (n == (size_t)-1) return (size_t)-1;
        w += n;
        if (next_p && *next_p == '\0') { // 末尾のエスケープされない '.' (絶対名)
            if (w + 1 >= cap) return (size_t)-1;
            out[w++] = '.';
        }
        p = next_p;
    }
    out[w] = '\0';
    return w;
}

size_t dns_name_zone_token(const char *name, char *out, size_t cap) {
    if (!name || !out || cap == 0) return (size_t)-1;
    size_t w = 0;
    for (const char *p = name; *p; p++) {
        size_t n = 1;
        bool esc = false;
        if (*p == '\\') { // 正規形のエスケープ (\. \\ \DDD) はそのまま写す
            n = (p[1] >= '0' && p[1] <= '9') ? 4 : 2;
            for (size_t k = 1; k < n; k++)
                if (p[k] == '\0') return (size_t)-1;
        } else if (strchr(";\"()$@", *p)) {
            esc = true;
        }
        if (w + n + (esc ? 1 : 0) >= cap) return (size_t)-1;
        if (esc) out[w++] = '\\';
        memcpy(out + w, p, n);
        w += n;
        p += n - 1;
    }
    out[w] = '\0';
    return w;
}

static size_t base32hex_decode(const char *in, uint8_t *out, size_t out_cap) {
    static const int8_t map[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
         0, 1, 2, 3, 4, 5, 6, 7, 8, 9,-1,-1,-1,-1,-1,-1,
        -1,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,
        25,26,27,28,29,30,31,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,
        25,26,27,28,29,30,31,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    };
    size_t in_len = strlen(in);
    size_t out_len = 0;
    uint32_t buffer = 0;
    int bits_left = 0;
    for (size_t i = 0; i < in_len; i++) {
        uint8_t c = (uint8_t)in[i];
        /* RFC 5155 s3.2: the next hashed owner name is base32hex without padding; review low L4 dns_wire.c [9]: a
         * character outside the alphabet (a typo) was skipped and the zone loaded with a different hash */
        int val = map[c];
        if (val == -1) return (size_t)-1;
        buffer = ((buffer << 5) | (uint32_t)val) & 0xFFFF;
        bits_left += 5;
        if (bits_left >= 8) {
            if (out_len >= out_cap) return (size_t)-1;
            out[out_len++] = (buffer >> (bits_left - 8)) & 0xFF;
            bits_left -= 8;
        }
    }
    /* the bits left over (fewer than 5) are padding and must be zero (as BIND's base32 decoder) */
    if (bits_left > 0 && (buffer & ((1u << bits_left) - 1)) != 0) return (size_t)-1;
    return out_len;
}

/* RFC 4034 §3.2: the expiration and inception times are either YYYYMMDDHHmmSS in UTC (always exactly 14 digits) or an
 * unsigned decimal number of seconds since 1970-01-01 (at most 10 digits, a 32-bit value). Anything else is an error
 * (review wire [7]; it used to give 0). A date is checked field by field and, as in BIND (dns_time32_fromtext), kept
 * modulo 2^32 (serial number arithmetic, RFC 4034 §3.1.5). */
bool dns_dnssec_time_from_text(const char *str, uint32_t *out) {
    size_t len = strlen(str);
    if (len == 0) return false;
    for (size_t i = 0; i < len; i++)
        if (str[i] < '0' || str[i] > '9') return false;
    if (len <= 10) {
        unsigned long long v = strtoull(str, NULL, 10);
        if (v > UINT32_MAX) return false;
        *out = (uint32_t)v;
        return true;
    }
    if (len != 14) return false;
    int year, month, day, hour, min, sec;
    if (sscanf(str, "%4d%2d%2d%2d%2d%2d", &year, &month, &day, &hour, &min, &sec) != 6) {
        return false;
    }
    static const int mdays[12] = { 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (year < 1970 || month < 1 || month > 12 || day < 1 || day > mdays[month - 1] ||
        (month == 2 && day == 29 && !((year % 4 == 0 && year % 100 != 0) || year % 400 == 0)) ||
        hour > 23 || min > 59 || sec > 60)
        return false;
    // "days from civil" algorithm (Howard Hinnant)
    int64_t y = year;
    if (month <= 2) y -= 1;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned mp = (unsigned)((month + 9) % 12);
    unsigned doy = (153 * mp + 2) / 5 + (unsigned)day - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days_since_epoch = era * 146097 + (int64_t)doe - 719468;

    int64_t total_seconds = days_since_epoch * 86400LL + hour * 3600LL + min * 60LL + sec;
    *out = (uint32_t)total_seconds;
    return true;
}

/* ---- The numbers of the DNSSEC / CERT fields in presentation form, as BIND 9.20 reads them ----
 * A number is a token that starts with a digit and has at most 12 characters: decimal, and for the KEY flags also hexadecimal with or
 * without "0x" (BIND: "0xC000", "1f"; RFC 2535 7.1 says only "an unsigned integer").  Anything else is a mnemonic, case-insensitive:
 * the protocols and algorithms of RFC 2535 7.1, the algorithms of RFC 4034 Appendix A.1 and its successors (the IANA registry), the
 * digest types of RFC 4034 Appendix A.2 / RFC 4509 / RFC 5933 / RFC 6605 and the certificate types of RFC 4398 2.1.  The tables are
 * BIND's: ECC (4) is not taken (BIND writes 4 as "4"), nor DSA-NSEC3-SHA1 / RSASHA1-NSEC3-SHA1 (the IANA names; BIND: NSEC3DSA,
 * NSEC3RSASHA1).  1: a number (in *v), 0: no number (look for a mnemonic), -1: a number out of range. */
static int bind_number(const char *s, unsigned long max, bool hex, unsigned long *v) {
    size_t n = s ? strlen(s) : 0;
    if (n == 0 || n > 12 || !isdigit((unsigned char)s[0])) return 0;
    size_t i = 0;
    unsigned long x = 0;
    while (i < n && isdigit((unsigned char)s[i])) x = x * 10 + (unsigned long)(s[i++] - '0');   /* (may wrap with 32 bits: checked below) */
    if (i < n) {
        if (!hex) return 0;
        i = (s[0] == '0' && (s[1] == 'x' || s[1] == 'X') && n > 2) ? 2 : 0;
        x = 0;
        for (; i < n; i++) {
            if (!isxdigit((unsigned char)s[i])) return 0;
            if (x > 0xFFFFFFFul) return -1;   /* above 32 bits: BIND's range error */
            x = x * 16 + (unsigned long)(isdigit((unsigned char)s[i]) ? s[i] - '0' : (tolower((unsigned char)s[i]) - 'a' + 10));
        }
    } else {
        const char *d = s + strspn(s, "0");
        size_t dn = strlen(d);
        if (dn > 10 || (dn == 10 && strcmp(d, "4294967295") > 0)) return -1;   /* above 32 bits (the loop may have wrapped): BIND's range error */
    }
    if (x > max) return -1;
    *v = x;
    return 1;
}

typedef struct { const char *name; unsigned value; } dns_mnemonic_t;

static const dns_mnemonic_t k_secalgs[] = {   /* BIND 9.20 secalgnames; the first name of a value is the one written */
    { "RSAMD5", 1 }, { "DH", 2 }, { "DSA", 3 }, { "RSASHA1", 5 }, { "NSEC3DSA", 6 }, { "NSEC3RSASHA1", 7 }, { "RSASHA256", 8 },
    { "RSASHA512", 10 }, { "ECCGOST", 12 }, { "ECDSAP256SHA256", 13 }, { "ECDSA256", 13 }, { "ECDSAP384SHA384", 14 }, { "ECDSA384", 14 },
    { "ED25519", 15 }, { "ED448", 16 }, { "INDIRECT", 252 }, { "PRIVATEDNS", 253 }, { "PRIVATEOID", 254 }, { NULL, 0 } };
static const dns_mnemonic_t k_secprotos[] = {   /* RFC 2535 7.1 */
    { "NONE", 0 }, { "TLS", 1 }, { "EMAIL", 2 }, { "DNSSEC", 3 }, { "IPSEC", 4 }, { "ALL", 255 }, { NULL, 0 } };
static const dns_mnemonic_t k_dsdigests[] = {   /* RFC 4034 A.2, RFC 4509, RFC 5933, RFC 6605 (BIND's names) */
    { "SHA-1", 1 }, { "SHA1", 1 }, { "SHA-256", 2 }, { "SHA256", 2 }, { "GOST", 3 }, { "SHA-384", 4 }, { "SHA384", 4 }, { NULL, 0 } };
static const dns_mnemonic_t k_certtypes[] = {   /* RFC 4398 2.1 */
    { "PKIX", 1 }, { "SPKI", 2 }, { "PGP", 3 }, { "IPKIX", 4 }, { "ISPKI", 5 }, { "IPGP", 6 }, { "ACPKIX", 7 }, { "IACPKIX", 8 },
    { "URI", 253 }, { "OID", 254 }, { NULL, 0 } };
/* RFC 2535 7.1 (bit 0 is the 0x8000 bit), KSK as BIND has it (RFC 4034 2.1.1: the SEP bit 15) */
static const dns_mnemonic_t k_keyflags[] = {
    { "NOCONF", 0x4000 }, { "NOAUTH", 0x8000 }, { "NOKEY", 0xC000 }, { "FLAG2", 0x2000 }, { "EXTEND", 0x1000 }, { "FLAG4", 0x0800 },
    { "FLAG5", 0x0400 }, { "USER", 0x0000 }, { "ZONE", 0x0100 }, { "HOST", 0x0200 }, { "NTYP3", 0x0300 }, { "FLAG8", 0x0080 },
    { "FLAG9", 0x0040 }, { "FLAG10", 0x0020 }, { "FLAG11", 0x0010 }, { "SIG0", 0 }, { "SIG1", 1 }, { "SIG2", 2 }, { "SIG3", 3 },
    { "SIG4", 4 }, { "SIG5", 5 }, { "SIG6", 6 }, { "SIG7", 7 }, { "SIG8", 8 }, { "SIG9", 9 }, { "SIG10", 10 }, { "SIG11", 11 },
    { "SIG12", 12 }, { "SIG13", 13 }, { "SIG14", 14 }, { "SIG15", 15 }, { "KSK", 1 }, { NULL, 0 } };

static bool mnemonic_number(const char *s, const dns_mnemonic_t *t, unsigned long max, unsigned long *v) {
    int r = bind_number(s, max, false, v);
    if (r != 0) return r > 0;
    for (; t->name; t++)
        if (strcasecmp(s, t->name) == 0) {
            *v = t->value;
            return true;
        }
    return false;
}

bool dns_secalg_from_text(const char *s, uint8_t *out) {
    unsigned long v;
    if (!s || !mnemonic_number(s, k_secalgs, 255, &v)) return false;
    if (out) *out = (uint8_t)v;
    return true;
}

bool dns_secproto_from_text(const char *s, uint8_t *out) {
    unsigned long v;
    if (!s || !mnemonic_number(s, k_secprotos, 255, &v)) return false;
    if (out) *out = (uint8_t)v;
    return true;
}

bool dns_dsdigest_from_text(const char *s, uint8_t *out) {
    unsigned long v;
    if (!s || !mnemonic_number(s, k_dsdigests, 255, &v)) return false;
    if (out) *out = (uint8_t)v;
    return true;
}

bool dns_cert_type_from_text(const char *s, uint16_t *out) {
    unsigned long v;
    if (!s || !mnemonic_number(s, k_certtypes, 65535, &v)) return false;
    if (out) *out = (uint16_t)v;
    return true;
}

/* KEY / DNSKEY / CDNSKEY flags: a number (decimal, or hexadecimal as BIND takes it), or mnemonics joined by '|' (RFC 2535 7.1), each
 * the first name of the table it begins (BIND 9.20 compares the length of what was written: "Z" is ZONE, "FLAG1" FLAG10), the values
 * or-ed together.  An empty mnemonic ("ZONE||HOST", "|ZONE") is refused: BIND reads it as NOCONF, the first name of the table */
bool dns_keyflags_from_text(const char *s, uint16_t *out) {
    unsigned long v = 0;
    int r = bind_number(s, 65535, true, &v);
    if (r != 0) {
        if (r < 0) return false;
        if (out) *out = (uint16_t)v;
        return true;
    }
    if (!s || !*s) return false;
    for (const char *p = s;;) {
        const char *bar = strchr(p, '|');
        size_t len = bar ? (size_t)(bar - p) : strlen(p);
        if (len == 0) return false;
        const dns_mnemonic_t *t = k_keyflags;
        while (t->name && !(strlen(t->name) >= len && strncasecmp(t->name, p, len) == 0)) t++;
        if (!t->name) return false;
        v |= t->value;
        if (!bar) break;
        p = bar + 1;
        if (!*p) break;   /* "ZONE|": BIND ends there */
    }
    if (out) *out = (uint16_t)v;
    return true;
}

/* the name BIND writes for an algorithm / a certificate type (CERT: RFC 4398 2.2; dig and named-compilezone write them), NULL for none */
const char *dns_secalg_mnemonic(uint8_t alg) {
    for (const dns_mnemonic_t *t = k_secalgs; t->name; t++)
        if (t->value == alg) return t->name;
    return NULL;
}

size_t dns_dnssec_alg_comment(uint8_t alg, const uint8_t *key, size_t n, char *out, size_t cap) {
    if (!out || cap == 0) return 0;
    out[0] = '\0';
    if (alg == 253 && key) {
        /* dns_name_fromregion() + dns_name_format(): dns_name_totext() without the final dot ("." for the root); '"' '(' ')' '.' ';' '\\' '@' '$'
         * get a backslash, an octet outside 0x21-0x7E is \DDD */
        size_t p = 0;
        if (dns_wire_name_bind(key, n, &p, NULL, false) == DNS_BW_OK) {
            size_t w = 0, i = 0;
            char t[1024];
            if (key[0] == 0) t[w++] = '.';
            while (key[i] != 0) {
                size_t l = key[i++];
                if (w) t[w++] = '.';
                for (size_t k = 0; k < l; k++, i++) {
                    uint8_t c = key[i];
                    if (strchr("\"().;\\@$", c) && c) { t[w++] = '\\'; t[w++] = (char)c; }
                    else if (c > 0x20 && c < 0x7F) t[w++] = (char)c;
                    else w += (size_t)snprintf(t + w, sizeof(t) - w, "\\%03u", (unsigned)c);
                }
            }
            t[w] = '\0';
            return (size_t)snprintf(out, cap, "%s", t);
        }
    } else if (alg == 254 && key && private_oid_ok(key, n)) {
        /* d2i_ASN1_OBJECT() + i2t_ASN1_OBJECT() into a buffer of DNS_NAME_FORMATSIZE (1024): OpenSSL's long name of a known OID, else the
         * dotted numbers; a text that does not fit is the algorithm's name (BIND generic_totext_key()) */
        const unsigned char *in = key + 1;
        ASN1_OBJECT *obj = d2i_ASN1_OBJECT(NULL, &in, key[0]);
        if (obj) {
            char t[1024];
            int r = i2t_ASN1_OBJECT(t, (int)sizeof(t), obj);
            ASN1_OBJECT_free(obj);
            if (r != -1 && (size_t)r < sizeof(t)) return (size_t)snprintf(out, cap, "%s", t);
        }
        ERR_clear_error();
    }
    const char *m = dns_secalg_mnemonic(alg);   /* dns_secalg_format(): BIND's name, else the number */
    return m ? (size_t)snprintf(out, cap, "%s", m) : (size_t)snprintf(out, cap, "%u", (unsigned)alg);
}

const char *dns_cert_type_mnemonic(uint16_t type) {
    for (const dns_mnemonic_t *t = k_certtypes; t->name; t++)
        if (t->value == type) return t->name;
    return NULL;
}

static size_t wire_name_length(const char *name) {
    if (!name) return (size_t)-1;
    size_t w_len = 0;
    const char *p = name;
    uint8_t label[64];
    while (p) {
        const char *next_p = NULL;
        int len = parse_label(p, label, &next_p);
        if (len < 0) return (size_t)-1;
        if (len == 0 && next_p && !(p == name && !*next_p)) return (size_t)-1;
        if (len > 0) {
            w_len += len + 1;
        }
        p = next_p;
    }
    w_len += 1;
    return w_len;
}

int extract_wire_name_to_buffer(const uint8_t *packet, size_t packet_len, size_t current_offset, size_t *next_offset, char *buf, size_t buf_size) {
    size_t p = current_offset;
    size_t written = 0;
    size_t total_wire_len = 0;
    while (1) {
        if (p >= packet_len) return -1;
        uint8_t len = packet[p];
        if ((len & 0xC0) != 0) {
            return -1; // RFC 8945 TSIG algorithm names MUST NOT be compressed (and reject extended labels)
        }
        p++;
        total_wire_len += 1 + len;
        if (total_wire_len > 255) return -1; // RFC 1035 §2.3.4
        if (len == 0) {
            if (written == 0) {
                if (written + 1 >= buf_size) return -1;
                buf[written++] = '.'; // ルート
            }
            if (written >= buf_size) return -1;
            buf[written++] = '\0';
            break;
        }
        if (p + len > packet_len || written + 1 >= buf_size) return -1;
        // expand_wire_name() と同じ正規形。区切りの '.' はラベルの後に置く。
        size_t n = dns_label_to_text(&packet[p], len, &buf[written], buf_size - written - 1);
        if (n == (size_t)-1) return -1;
        written += n;
        buf[written++] = '.';
        p += len;
    }
    *next_offset = p; 
    return 0;
}

/* TSIGアルゴリズム名 -> EVP_MD の対応表。tsig_algorithm_from_name() と
 * tsig_prewarm_crypto() の両方がこの表を参照するため、アルゴリズムを追加/削除
 * しても「プリウォーム対象」が自動的に追従する(表の更新漏れによる
 * Capsicum内でのOpenSSL遅延初期化の再発を防ぐ)。 */
static const struct { const char *name; const EVP_MD *(*fn)(void); } g_tsig_alg_table[] = {
    { "hmac-md5.sig-alg.reg.int", EVP_md5 },
    { "hmac-md5",    EVP_md5    },
    { "hmac-sha1",   EVP_sha1   },
    { "hmac-sha224", EVP_sha224 },
    { "hmac-sha256", EVP_sha256 },
    { "hmac-sha384", EVP_sha384 },
    { "hmac-sha512", EVP_sha512 },
};
#define TSIG_ALG_TABLE_LEN (sizeof(g_tsig_alg_table) / sizeof(g_tsig_alg_table[0]))

static const EVP_MD *tsig_algorithm_from_name(const char *alg) {
    if (!alg) return NULL;
    size_t len = strlen(alg);
    if (len > 0 && alg[len - 1] == '.') len--;
    for (size_t i = 0; i < TSIG_ALG_TABLE_LEN; i++) {
        if (strncasecmp(alg, g_tsig_alg_table[i].name, len) == 0 && strlen(g_tsig_alg_table[i].name) == len) {
            return g_tsig_alg_table[i].fn();
        }
    }
    return NULL;
}

bool tsig_prewarm_crypto(void) {
    /* OpenSSL 3.x は最初の暗号API呼び出しで遅延初期化を行い、その際に
     * openssl.cnf をopen()する(1.1.x でも同様の遅延初期化がある)。Capsicum の
     * capability mode (cap_enter後) では open() が ECAPMODE で失敗し、
     * PROC_TRAPCAP_CTL_ENABLE 下では SIGTRAP でプロセスが即死する。
     * そのため cap_enter() より前に、サンドボックス内で使う全HMACアルゴリズム
     * (TSIG各種 + karictl制御チャネルのHMAC-SHA256)を一度実行して初期化と
     * アルゴリズムのfetchを済ませておく。 */
    bool all_ok = true;
    unsigned char md[EVP_MAX_MD_SIZE];
    static const unsigned char key[] = "prewarm-key";
    static const unsigned char msg[] = "prewarm-msg";
    for (size_t i = 0; i < TSIG_ALG_TABLE_LEN; i++) {
        const EVP_MD *evp_md = g_tsig_alg_table[i].fn();
        unsigned int md_len = 0;
        if (!evp_md || !HMAC(evp_md, key, (int)(sizeof(key) - 1), msg, sizeof(msg) - 1, md, &md_len) || md_len == 0)
            all_ok = false;
    }
    OPENSSL_cleanse(md, sizeof(md));
    return all_ok;
}

bool tsig_algorithm_is_supported(const char *alg) {
    return tsig_algorithm_from_name(alg) != NULL;
}

const EVP_MD *tsig_algorithm_evp_md(const char *alg) {
    return tsig_algorithm_from_name(alg);
}

size_t tsig_rr_wire_size(const char *key_name, const char *alg, uint16_t tsig_error) {
    size_t kl = wire_name_length(key_name), al = wire_name_length(alg);
    if (kl == (size_t)-1 || al == (size_t)-1) return 0;
    return kl + 10 /* TYPE CLASS TTL RDLENGTH */ + al + 10 /* Time Signed, Fudge, MAC Size */
         + EVP_MAX_MD_SIZE + 6 /* Original ID, Error, Other Len */ + (tsig_error == 18 ? 6 : 0);
}

int tsig_sign_packet(uint8_t *packet, size_t *packet_len, size_t max_len, tsig_key_t *key, uint16_t tsig_error,
                     uint8_t *prior_mac, size_t *prior_mac_len,
                     const uint8_t *unsigned_intermediate_msgs, size_t unsigned_intermediate_msgs_len,
                     bool is_subsequent) {
    return tsig_sign_packet_ex(packet, packet_len, max_len, key, tsig_error, prior_mac, prior_mac_len,
                               unsigned_intermediate_msgs, unsigned_intermediate_msgs_len, is_subsequent, NULL);
}

int tsig_sign_packet_ex(uint8_t *packet, size_t *packet_len, size_t max_len, tsig_key_t *key, uint16_t tsig_error,
                        uint8_t *prior_mac, size_t *prior_mac_len,
                        const uint8_t *unsigned_intermediate_msgs, size_t unsigned_intermediate_msgs_len,
                        bool is_subsequent, const tsig_sign_times_t *times) {
    if (!key) return -1;
    if (*packet_len < DNS_HEADER_SIZE) return -1; // OOBアクセスの防止

    const char *alg = key->algorithm ? key->algorithm : "hmac-sha256";
    size_t keyname_wire_len = wire_name_length(key->name);
    size_t alg_wire_len = wire_name_length(alg);

    if (keyname_wire_len == (size_t)-1 || alg_wire_len == (size_t)-1) return -1;

    /* MAC 本体は実際のアルゴリズムに関わらず最大値で安全側に見積もる */
    size_t needed = tsig_rr_wire_size(key->name, alg, tsig_error);
    if (needed == 0 || *packet_len + needed > max_len) return -1;
    size_t pre_mac_len = *packet_len;
    size_t pre_mac_cap = pre_mac_len
                       + (prior_mac_len && *prior_mac_len > 0 ? *prior_mac_len + 2 : 0)
                       + unsigned_intermediate_msgs_len
                       + keyname_wire_len + 6 + alg_wire_len
                       + 8 /* time+fudge */
                       + 4 /* error+otherlen */
                       + (tsig_error == 18 ? 6 : 0);

    uint8_t *pre_mac = NULL;
    uint8_t pre_mac_stack[TSIG_PRE_MAC_STACK];
    bool use_malloc = pre_mac_cap > sizeof(pre_mac_stack);
    if (use_malloc) pre_mac = malloc(pre_mac_cap);
    else pre_mac = pre_mac_stack;
    if (!pre_mac) return -1;
    size_t offset = 0;
    if (prior_mac_len && *prior_mac_len > 0) {
        pre_mac[offset++] = *prior_mac_len >> 8;
        pre_mac[offset++] = *prior_mac_len & 0xFF;
        memcpy(&pre_mac[offset], prior_mac, *prior_mac_len);
        offset += *prior_mac_len;
    }
    if (unsigned_intermediate_msgs && unsigned_intermediate_msgs_len > 0) {
        memcpy(&pre_mac[offset], unsigned_intermediate_msgs, unsigned_intermediate_msgs_len);
        offset += unsigned_intermediate_msgs_len;
    }
    memcpy(&pre_mac[offset], packet, pre_mac_len);
    offset += pre_mac_len;
    if (!is_subsequent) {
        /* RFC 8945 §4.3.3: 鍵名とアルゴリズム名は正規ワイヤ形式 (小文字。write_uncompressed_name) */
        long w = write_uncompressed_name(pre_mac, offset, pre_mac_cap, key->name);
        if (w < 0) { if (use_malloc) free(pre_mac); return -1; }
        offset += (size_t)w;
        pre_mac[offset++] = 0; pre_mac[offset++] = 255;
        pre_mac[offset++] = 0; pre_mac[offset++] = 0; pre_mac[offset++] = 0; pre_mac[offset++] = 0;
        w = write_uncompressed_name(pre_mac, offset, pre_mac_cap, alg);
        if (w < 0) { if (use_malloc) free(pre_mac); return -1; }
        offset += (size_t)w;
    }
    /* RFC 8945 §5.2.3: BADTIME の応答は Time Signed と Fudge にクライアントの値を入れる */
    uint64_t now = times ? times->time_signed
                         : ((key->fuzztime > 0) ? (uint64_t)key->fuzztime : (uint64_t)time(NULL));
    uint16_t fudge = times ? times->fudge : 300;
    uint64_t now_48 = (uint64_t)time(NULL); /* BADTIME の Other Data: サーバーの現在時刻 */
    pre_mac[offset++] = (now >> 40) & 0xFF; pre_mac[offset++] = (now >> 32) & 0xFF;
    pre_mac[offset++] = (now >> 24) & 0xFF; pre_mac[offset++] = (now >> 16) & 0xFF;
    pre_mac[offset++] = (now >> 8) & 0xFF; pre_mac[offset++] = now & 0xFF;
    pre_mac[offset++] = fudge >> 8; pre_mac[offset++] = fudge & 0xFF;
    if (!is_subsequent) {
        pre_mac[offset++] = tsig_error >> 8; pre_mac[offset++] = tsig_error & 0xFF; // Error
        if (tsig_error == 18) {
            pre_mac[offset++] = 0; pre_mac[offset++] = 6; // Other Len
            pre_mac[offset++] = (now_48 >> 40) & 0xFF; pre_mac[offset++] = (now_48 >> 32) & 0xFF;
            pre_mac[offset++] = (now_48 >> 24) & 0xFF; pre_mac[offset++] = (now_48 >> 16) & 0xFF;
            pre_mac[offset++] = (now_48 >> 8) & 0xFF; pre_mac[offset++] = now_48 & 0xFF;
        } else {
            pre_mac[offset++] = 0; pre_mac[offset++] = 0; // Other Len
        }
    }
    unsigned int mac_len = 0; unsigned char mac[EVP_MAX_MD_SIZE];
    if (tsig_error == 16 || tsig_error == 17) {
        // RFC 8945 §5.3.2: BADSIG / BADKEY の応答は無署名 (MAC Size 0、MAC は空)
        mac_len = 0;
    } else if (key->secret_decoded_len > 0) {
        const EVP_MD *evp_md = tsig_algorithm_from_name(alg);
        if (!evp_md) {
            if (use_malloc) free(pre_mac);
            return -1;
        }
        /* review dns_wire.c [6]: a failed HMAC must not leave an answer that looks signed but carries an empty MAC */
        if (!HMAC(evp_md, key->secret_decoded, key->secret_decoded_len, pre_mac, offset, mac, &mac_len) || mac_len == 0) {
            if (use_malloc) free(pre_mac);
            return -1;
        }
    }
    if (use_malloc) free(pre_mac);

    if (prior_mac_len && prior_mac) {
        *prior_mac_len = mac_len;
        if (mac_len > 0) memcpy(prior_mac, mac, mac_len);
    }

    size_t p_offset = *packet_len;
    long w2 = write_uncompressed_name(packet, p_offset, max_len, key->name);
    if (w2 < 0) return -1;
    p_offset += (size_t)w2;
    packet[p_offset++] = 0; packet[p_offset++] = 250; // TSIG
    packet[p_offset++] = 0; packet[p_offset++] = 255; // ANY
    packet[p_offset++] = 0; packet[p_offset++] = 0; packet[p_offset++] = 0; packet[p_offset++] = 0; // TTL
    size_t rdata_len_idx = p_offset; p_offset += 2;
    w2 = write_uncompressed_name(packet, p_offset, max_len, alg);
    if (w2 < 0) return -1;
    p_offset += (size_t)w2;
    packet[p_offset++] = (now >> 40) & 0xFF; packet[p_offset++] = (now >> 32) & 0xFF;
    packet[p_offset++] = (now >> 24) & 0xFF; packet[p_offset++] = (now >> 16) & 0xFF;
    packet[p_offset++] = (now >> 8) & 0xFF; packet[p_offset++] = now & 0xFF;
    packet[p_offset++] = fudge >> 8; packet[p_offset++] = fudge & 0xFF;
    packet[p_offset++] = mac_len >> 8; packet[p_offset++] = mac_len & 0xFF;
    if (mac_len > 0) {
        memcpy(&packet[p_offset], mac, mac_len);
        p_offset += mac_len;
    }
    packet[p_offset++] = packet[0]; packet[p_offset++] = packet[1]; // Orig ID
    packet[p_offset++] = tsig_error >> 8; packet[p_offset++] = tsig_error & 0xFF; // Error
    if (tsig_error == 18) {
        packet[p_offset++] = 0; packet[p_offset++] = 6; // Other Len
        packet[p_offset++] = (now_48 >> 40) & 0xFF; packet[p_offset++] = (now_48 >> 32) & 0xFF;
        packet[p_offset++] = (now_48 >> 24) & 0xFF; packet[p_offset++] = (now_48 >> 16) & 0xFF;
        packet[p_offset++] = (now_48 >> 8) & 0xFF; packet[p_offset++] = now_48 & 0xFF;
    } else {
        packet[p_offset++] = 0; packet[p_offset++] = 0; // Other Len
    }
    uint16_t rdlen = p_offset - rdata_len_idx - 2;
    packet[rdata_len_idx] = rdlen >> 8; packet[rdata_len_idx+1] = rdlen & 0xFF;
    uint16_t arcount = (packet[10] << 8) | packet[11]; arcount++;
    packet[10] = arcount >> 8; packet[11] = arcount & 0xFF;
    *packet_len = p_offset;
    return 0;
}

int tsig_parse_rr(const uint8_t *packet, size_t packet_len, tsig_rr_t *out) {
    if (!packet || packet_len < DNS_HEADER_SIZE) return 0;
    uint16_t qdcount = (packet[4] << 8) | packet[5], ancount = (packet[6] << 8) | packet[7];
    uint16_t nscount = (packet[8] << 8) | packet[9], arcount = (packet[10] << 8) | packet[11];
    if (arcount == 0) return 0;
    size_t offset = DNS_HEADER_SIZE;
    for (int i = 0; i < qdcount; i++) {
        if (skip_name_inplace(packet, packet_len, &offset) != 0 || offset + 4 > packet_len) return 0;
        offset += 4;
    }
    uint32_t total = (uint32_t)ancount + nscount + arcount;
    size_t tsig_rr = 0;
    int tsig_count = 0;
    bool tsig_last = false;
    for (uint32_t i = 0; i < total; i++) {
        size_t rr = offset;
        /* TSIG より後ろが読めなければ、TSIG は最後の RR ではない (RFC 8945 §5.2) */
        if (skip_name_inplace(packet, packet_len, &offset) != 0 || offset + 10 > packet_len)
            return tsig_count ? -1 : 0;
        uint16_t type = (packet[offset] << 8) | packet[offset + 1];
        uint16_t rdlen = (packet[offset + 8] << 8) | packet[offset + 9];
        if (offset + 10 + rdlen > packet_len) return (tsig_count || type == 250) ? -1 : 0;
        if (type == 250) {
            tsig_count++;
            tsig_rr = rr;
            tsig_last = (i == total - 1) && (i >= (uint32_t)ancount + nscount);
        }
        offset += 10 + (size_t)rdlen;
    }
    if (tsig_count == 0) return 0;
    /* RFC 8945 §5.2: TSIG は追加セクションの最後にただ 1 つ。それ以外は FORMERR */
    if (tsig_count > 1 || !tsig_last) return -1;

    size_t p;
    if (expand_wire_name_to_buffer(packet, packet_len, tsig_rr, &p, out->key_name, sizeof(out->key_name)) < 0)
        return -1;
    if (p + 10 > packet_len) return -1;
    uint16_t class = (packet[p + 2] << 8) | packet[p + 3];
    if (class != 255) return -1; // RFC 8945 §4.2: CLASS MUST be ANY
    size_t rdata_end = p + 10 + (((size_t)packet[p + 8] << 8) | packet[p + 9]);
    p += 10;
    /* RFC 8945 §4.2: Algorithm Name は圧縮しない */
    if (extract_wire_name_to_buffer(packet, rdata_end, p, &p, out->alg_name, sizeof(out->alg_name)) != 0) return -1;
    if (p + 10 > rdata_end) return -1;
    out->rr_offset = tsig_rr;
    out->timers_offset = p;
    out->time_signed = ((uint64_t)packet[p] << 40) | ((uint64_t)packet[p + 1] << 32) |
                       ((uint64_t)packet[p + 2] << 24) | ((uint64_t)packet[p + 3] << 16) |
                       ((uint64_t)packet[p + 4] << 8) | (uint64_t)packet[p + 5];
    out->fudge = (packet[p + 6] << 8) | packet[p + 7];
    out->mac_size = (packet[p + 8] << 8) | packet[p + 9];
    p += 10;
    if (p + out->mac_size + 6 > rdata_end) return -1;
    out->mac = &packet[p];
    p += out->mac_size;
    out->orig_id = (packet[p] << 8) | packet[p + 1];
    out->error = (packet[p + 2] << 8) | packet[p + 3];
    out->other_len = (packet[p + 4] << 8) | packet[p + 5];
    p += 6;
    if (p + out->other_len > rdata_end) return -1;
    out->other = &packet[p];
    return 1;
}

int tsig_verify_packet(const uint8_t *packet, size_t packet_len, tsig_key_t *key,
                       const uint8_t *prior_mac, size_t prior_mac_len,
                       const uint8_t *unsigned_intermediate_msgs, size_t unsigned_intermediate_msgs_len,
                       bool is_subsequent,
                       uint8_t *mac_out, size_t *mac_len_out) {
    return tsig_verify_packet_ex(packet, packet_len, key, prior_mac, prior_mac_len,
                                 unsigned_intermediate_msgs, unsigned_intermediate_msgs_len, is_subsequent,
                                 mac_out, mac_len_out, NULL);
}

int tsig_verify_packet_ex(const uint8_t *packet, size_t packet_len, tsig_key_t *key,
                          const uint8_t *prior_mac, size_t prior_mac_len,
                          const uint8_t *unsigned_intermediate_msgs, size_t unsigned_intermediate_msgs_len,
                          bool is_subsequent,
                          uint8_t *mac_out, size_t *mac_len_out, tsig_verify_info_t *info) {
    if (!key || !packet || packet_len < DNS_HEADER_SIZE) return -1;
    tsig_rr_t rr;
    int pr = tsig_parse_rr(packet, packet_len, &rr);
    if (pr == 0) return -1;
    if (pr < 0) return TSIG_VERIFY_FORMERR;
    if (info) {
        info->time_signed = rr.time_signed;
        info->fudge = rr.fudge;
        info->error = rr.error;
        info->truncated = false;
    }

    /* RFC 8945 §5.2: 鍵 → MAC → 時刻の順に調べる。
     * §5.2.1: 鍵名 (DNS 名として比較) かアルゴリズムが違えば BADKEY */
    const char *alg = key->algorithm ? key->algorithm : "hmac-sha256";
    const EVP_MD *evp_md = tsig_algorithm_from_name(rr.alg_name);
    if (!evp_md || evp_md != tsig_algorithm_from_name(alg) || !domain_names_match_ci(rr.key_name, key->name) ||
        key->secret_decoded_len == 0)   /* (no key octets: an HMAC over an empty key is one anybody can compute) */
        return 17; // BADKEY
    size_t hash_len = (size_t)EVP_MD_size(evp_md);

    /* RFC 8945 §5.3.2: サーバーは鍵や MAC のエラーを MAC Size 0 の無署名で返す。要求への応答を
     * 検証しているときは、その Error をそのまま返す (呼び出し側が BADSIG/BADKEY を表示できるように) */
    if (rr.mac_size == 0 && prior_mac && prior_mac_len > 0 && !is_subsequent &&
        (rr.error == 16 || rr.error == 17))
        return rr.error;
    /* RFC 8945 §5.2.2.1: MAC Size がハッシュ長より大きい、または max(10, ハッシュ長/2) より小さいと FORMERR */
    size_t min_mac = hash_len / 2 > 10 ? hash_len / 2 : 10;
    if (rr.mac_size > hash_len || rr.mac_size < min_mac) return TSIG_VERIFY_FORMERR;

    size_t last_rr_offset = rr.rr_offset;
    uint16_t arcount = (packet[10] << 8) | packet[11];
    size_t keyname_wire_len = wire_name_length(key->name);
    size_t alg_wire_len = wire_name_length(rr.alg_name);
    if (keyname_wire_len == (size_t)-1 || alg_wire_len == (size_t)-1) return -1;
    size_t pre_mac_cap = (prior_mac_len > 0 ? prior_mac_len + 2 : 0)
                       + unsigned_intermediate_msgs_len
                       + last_rr_offset + keyname_wire_len + 6 + alg_wire_len + 8 + 4 + rr.other_len;

    uint8_t *pre_mac = NULL;
    uint8_t pre_mac_stack[TSIG_PRE_MAC_STACK];
    bool use_malloc = pre_mac_cap > sizeof(pre_mac_stack);
    if (use_malloc) pre_mac = malloc(pre_mac_cap);
    else pre_mac = pre_mac_stack;
    if (!pre_mac) return -1;

    size_t p_offset = 0;
    if (prior_mac && prior_mac_len > 0) {
        pre_mac[p_offset++] = prior_mac_len >> 8;
        pre_mac[p_offset++] = prior_mac_len & 0xFF;
        memcpy(&pre_mac[p_offset], prior_mac, prior_mac_len);
        p_offset += prior_mac_len;
    }
    if (unsigned_intermediate_msgs && unsigned_intermediate_msgs_len > 0) {
        memcpy(&pre_mac[p_offset], unsigned_intermediate_msgs, unsigned_intermediate_msgs_len);
        p_offset += unsigned_intermediate_msgs_len;
    }

    /* RFC 8945 §4.3.2: TSIG を除き、ARCOUNT を 1 減らし、ID を Original ID に置き換えたメッセージ。
     * Original ID がメッセージ ID と違ってもよい (§4.2: 転送された UPDATE。R-20) */
    memcpy(&pre_mac[p_offset], packet, last_rr_offset);
    pre_mac[p_offset + 0] = rr.orig_id >> 8; pre_mac[p_offset + 1] = rr.orig_id & 0xFF;
    uint16_t new_arcount = arcount - 1;
    pre_mac[p_offset + 10] = new_arcount >> 8; pre_mac[p_offset + 11] = new_arcount & 0xFF;
    p_offset += last_rr_offset;

    if (!is_subsequent) {
        /* RFC 8945 §4.3.3: 鍵名とアルゴリズム名は正規ワイヤ形式 (小文字) */
        long w3 = write_uncompressed_name(pre_mac, p_offset, pre_mac_cap, key->name);
        if (w3 < 0) { if (use_malloc) free(pre_mac); return -1; }
        p_offset += (size_t)w3;

        if (p_offset + 6 > pre_mac_cap) { if (use_malloc) free(pre_mac); return -1; }
        pre_mac[p_offset++] = 0; pre_mac[p_offset++] = 255;
        pre_mac[p_offset++] = 0; pre_mac[p_offset++] = 0; pre_mac[p_offset++] = 0; pre_mac[p_offset++] = 0;

        w3 = write_uncompressed_name(pre_mac, p_offset, pre_mac_cap, rr.alg_name);
        if (w3 < 0) { if (use_malloc) free(pre_mac); return -1; }
        p_offset += (size_t)w3;
    }

    if (p_offset + 8 + (!is_subsequent ? 4 + rr.other_len : 0) > pre_mac_cap) { if (use_malloc) free(pre_mac); return -1; }
    memcpy(&pre_mac[p_offset], &packet[rr.timers_offset], 8); p_offset += 8;
    if (!is_subsequent) {
        pre_mac[p_offset++] = rr.error >> 8; pre_mac[p_offset++] = rr.error & 0xFF;
        pre_mac[p_offset++] = rr.other_len >> 8; pre_mac[p_offset++] = rr.other_len & 0xFF;
        if (rr.other_len > 0) { memcpy(&pre_mac[p_offset], rr.other, rr.other_len); p_offset += rr.other_len; }
    }
    unsigned int calc_mac_len = 0; unsigned char calc_mac[EVP_MAX_MD_SIZE];
    HMAC(evp_md, key->secret_decoded, key->secret_decoded_len, pre_mac, p_offset, calc_mac, &calc_mac_len);
    if (use_malloc) free(pre_mac);
    /* 切り詰めた MAC は先頭 mac_size オクテットだけを比べる (RFC 8945 §5.2.2.1) */
    if (calc_mac_len < rr.mac_size || const_time_memcmp(calc_mac, rr.mac, rr.mac_size) != 0) return 16; // BADSIG
    /* 検証できた MAC は BADTIME のときも返す (RFC 8945 §5.3.2: BADTIME の応答は要求の MAC を含めて署名) */
    if (mac_out && mac_len_out) {
        *mac_len_out = rr.mac_size;
        memcpy(mac_out, rr.mac, rr.mac_size);
    }
    if (info) info->truncated = rr.mac_size < hash_len;
    uint64_t now = (key->fuzztime > 0) ? (uint64_t)key->fuzztime : (uint64_t)time(NULL);
    uint64_t upper = (UINT64_MAX - rr.fudge < rr.time_signed) ? UINT64_MAX : rr.time_signed + rr.fudge;
    uint64_t lower = (rr.time_signed < rr.fudge) ? 0 : rr.time_signed - rr.fudge;
    if (now > upper || now < lower) return 18; // BADTIME (RFC 8945 §5.2.3)
    return 0;
}

bool packet_has_tsig(const uint8_t *packet, size_t packet_len) {
    tsig_rr_t rr;
    return tsig_parse_rr(packet, packet_len, &rr) == 1;
}

// ============================================================================
// 6.5 SIG(0) (RFC 2931 / RFC 3007) トランザクション署名 & DNSKEY Key Tag
// ============================================================================

/* RFC 4034 appendix B: the code is in dns_dnssec_key.c (rank 0, shared with the signer) */
uint16_t compute_dnskey_tag(const uint8_t *rdata, size_t rdlen) {
    return dns_dnssec_key_tag(rdata, rdlen);
}

/* SIG(0) signs with the algorithms dag has always had: 8, 13, 14, 15 and 18 (the shared key code also does 10 and 16, which
 * the SIG(0) paths do not take: no behaviour change) */
bool sig0_algorithm_supported(uint8_t algorithm) {
    return algorithm == DNSSEC_ALG_RSASHA256 || algorithm == DNSSEC_ALG_ECDSAP256SHA256 || algorithm == DNSSEC_ALG_ECDSAP384SHA384 ||
           algorithm == DNSSEC_ALG_ED25519 || algorithm == DNSSEC_ALG_MLDSA44;
}

uint16_t compute_sig0_keytag(const sig0_key_t *key) {
    if (!key || !key->pkey || !sig0_algorithm_supported(key->algorithm)) return 0;
    uint8_t rdata[DNSSEC_DNSKEY_RDATA_MAX]; // ML-DSA-44 の公開鍵 (1312 オクテット) も入る大きさ
    size_t rdlen = dns_dnssec_dnskey_rdata(key->pkey, key->algorithm, 0, rdata, sizeof(rdata));
    if (rdlen == 0) return 0;
    return dns_dnssec_key_tag(rdata, rdlen);
}

int sig0_sign_packet(uint8_t *packet, size_t *packet_len, size_t max_len, sig0_key_t *key) {
    if (!packet || !packet_len || !key || !key->pkey || !key->signer_name) return -1;
    if (*packet_len < DNS_HEADER_SIZE) return -1;

    // 1. ARCOUNTをインクリメント(SIG(0) RRを追加する前提で、ダイジェスト計算に含める)
    uint16_t orig_arcount = (packet[10] << 8) | packet[11];
    if (orig_arcount == 65535) return -1;
    packet[10] = (uint8_t)((orig_arcount + 1) >> 8);
    packet[11] = (uint8_t)((orig_arcount + 1) & 0xFF);

    // 2. SIG RDATA (署名フィールドを除く部分) を構築
    uint8_t sig_rdata_prefix[2 + 1 + 1 + 4 + 4 + 4 + 2 + 256];
    size_t p = 0;
    sig_rdata_prefix[p++] = 0; sig_rdata_prefix[p++] = 0; // Type Covered = 0
    sig_rdata_prefix[p++] = key->algorithm;
    sig_rdata_prefix[p++] = 0; // Labels = 0
    memset(&sig_rdata_prefix[p], 0, 4); p += 4; // Original TTL = 0

    uint64_t now = (key->fuzztime > 0) ? (uint64_t)key->fuzztime : (uint64_t)time(NULL);
    uint32_t fudge = 300;
    uint32_t expire = (uint32_t)(now + fudge);
    /* BIND dns_dnssec_signmessage: the validity window is now +- fudge, so a verifier whose clock is a few seconds
     * behind does not see an inception in the future (review low L4 dns_wire.c [16]) */
    uint32_t inception = (uint32_t)(now - fudge);
    sig_rdata_prefix[p++] = (uint8_t)((expire >> 24) & 0xFF);
    sig_rdata_prefix[p++] = (uint8_t)((expire >> 16) & 0xFF);
    sig_rdata_prefix[p++] = (uint8_t)((expire >> 8) & 0xFF);
    sig_rdata_prefix[p++] = (uint8_t)(expire & 0xFF);

    sig_rdata_prefix[p++] = (uint8_t)((inception >> 24) & 0xFF);
    sig_rdata_prefix[p++] = (uint8_t)((inception >> 16) & 0xFF);
    sig_rdata_prefix[p++] = (uint8_t)((inception >> 8) & 0xFF);
    sig_rdata_prefix[p++] = (uint8_t)(inception & 0xFF);

    uint16_t keytag = key->key_tag ? key->key_tag : compute_sig0_keytag(key);
    sig_rdata_prefix[p++] = (uint8_t)(keytag >> 8);
    sig_rdata_prefix[p++] = (uint8_t)(keytag & 0xFF);

    // Signer's Name (write_uncompressed_name is downcased canonical wire format)
    long name_len = write_uncompressed_name(sig_rdata_prefix, p, sizeof(sig_rdata_prefix), key->signer_name);
    if (name_len < 0) {
        packet[10] = (uint8_t)(orig_arcount >> 8);
        packet[11] = (uint8_t)(orig_arcount & 0xFF);
        return -1;
    }
    p += (size_t)name_len;

    // 3. 署名対象データ = sig_rdata_prefix || 元のメッセージ全体(ARCOUNTは加算前の値) (RFC 2931 3.1)
    // 4096バイト以下ならスタックバッファでゼロアロケーション
    size_t to_sign_len = *packet_len + p;
    uint8_t stack_to_sign[4096];
    uint8_t *to_sign = (to_sign_len <= sizeof(stack_to_sign)) ? stack_to_sign : malloc(to_sign_len);
    if (!to_sign) {
        packet[10] = (uint8_t)(orig_arcount >> 8);
        packet[11] = (uint8_t)(orig_arcount & 0xFF);
        return -1;
    }
    /* RFC 2931 section 3.1: data = RDATA(sig fields, signature omitted) | (request - SIG(0)), where the request is
     * taken BEFORE its RR counts are adjusted for the SIG(0). The order used to be "message(ARCOUNT+1) | RDATA",
     * which no RFC-conformant verifier (BIND, ...) accepts. */
    memcpy(to_sign, sig_rdata_prefix, p);
    memcpy(to_sign + p, packet, *packet_len);
    to_sign[p + 10] = (uint8_t)(orig_arcount >> 8);
    to_sign[p + 11] = (uint8_t)(orig_arcount & 0xFF);

    // 4. 署名 (dns_dnssec_key.c: RSA/SHA-256 は PKCS#1 v1.5、ECDSA は RFC 6605 §4 の固定幅 r|s、Ed25519 と ML-DSA-44 は pure)
    uint8_t sig[DNSSEC_SIG_MAX + 32]; // ML-DSA-44 の署名は 2420 オクテット
    size_t sig_len = 0;
    int sign_rc = sig0_algorithm_supported(key->algorithm)
                      ? dns_dnssec_sign(key->pkey, key->algorithm, 0, to_sign, to_sign_len, sig, sizeof(sig), &sig_len) : -1;
    if (to_sign != stack_to_sign) free(to_sign);
    if (sign_rc != 0) {
        packet[10] = (uint8_t)(orig_arcount >> 8);
        packet[11] = (uint8_t)(orig_arcount & 0xFF);
        return -1;
    }

    // 5. 厳格なバッファ境界チェック
    size_t off = *packet_len;
    size_t total_sig_rr_len = 1 + 10 + p + sig_len;
    if (off + total_sig_rr_len > max_len) {
        fprintf(stderr, "error: packet buffer too small for SIG(0) RR (need %zu, max %zu)\n",
                off + total_sig_rr_len, max_len);
        packet[10] = (uint8_t)(orig_arcount >> 8);
        packet[11] = (uint8_t)(orig_arcount & 0xFF);
        return -1;
    }

    // 6. SIG(0) RR をパケットに追記 (owner=".", TYPE=24, CLASS=255, TTL=0)
    packet[off++] = 0; // owner = root
    packet[off++] = 0; packet[off++] = 24;  // TYPE = SIG
    packet[off++] = 0; packet[off++] = 255; // CLASS = ANY
    memset(&packet[off], 0, 4); off += 4;   // TTL = 0
    uint16_t rdlen = (uint16_t)(p + sig_len);
    packet[off++] = (uint8_t)(rdlen >> 8);
    packet[off++] = (uint8_t)(rdlen & 0xFF);
    memcpy(&packet[off], sig_rdata_prefix, p); off += p;
    memcpy(&packet[off], sig, sig_len); off += sig_len;

    *packet_len = off;
    return 0;
}

// ============================================================================
// 7. インメモリDNSパケット高速処理・統合スタブ
// ============================================================================

int write_dns_name_str(uint8_t *packet_buf, uint16_t *offset, const char *name, compress_ctx_t *ctx, size_t max_len) {
    if (!ctx) {
        /* D17-4: the case as written, like the compressed form (RFC 4343 s2-s4: a response keeps the case of the zone data;
         * the lower-case canonical form is only for DNSSEC, dns_record_canonical_rdata()) */
        long w = write_uncompressed_name_ext(packet_buf, *offset, max_len, name, false);
        if (w < 0) return -1;
        *offset += w;
        return 0;
    }
    uint8_t wire[256];
    size_t w_len = 0;
    const char *p = name;
    uint8_t label[64];
    while (p) {
        const char *next_p = NULL;
        int len = parse_label(p, label, &next_p);
        if (len < 0) return -1;
        if (len == 0 && next_p && !(p == name && !*next_p)) return -1;
        if (len > 0) {
            if (w_len + len + 1 > 255) return -1;
            wire[w_len++] = (uint8_t)len;
            memcpy(&wire[w_len], label, len);
            w_len += len;
        }
        p = next_p;
    }
    if (w_len + 1 > 255) return -1;
    wire[w_len++] = 0;
    return compress_name(packet_buf, offset, wire, ctx, max_len);
}


// Type Bitmap (NSEC/NSEC3/CSYNC用) を構築するヘルパー。型の一覧は rdata[] の一部なので MAX_RDATA 個以下で、
// 作業領域はスタックに置く (X-23: 問い合わせの応答を組み立てる経路なので malloc しない。ホットパスの動的確保禁止則)。
static int encode_type_bitmap(uint8_t *res, size_t max_res_len, uint16_t *offset, char *const *types, int type_count) {
    if (type_count == 0) return 0;
    if (type_count < 0 || type_count > MAX_RDATA) return -1;

    uint16_t codes[MAX_RDATA];
    for (int i = 0; i < type_count; i++) {
        codes[i] = get_type_code(types[i]);
    }
    
    for (int i = 0; i < type_count - 1; i++) {
        for (int j = i + 1; j < type_count; j++) {
            if (codes[i] > codes[j]) {
                uint16_t tmp = codes[i];
                codes[i] = codes[j];
                codes[j] = tmp;
            }
        }
    }
    
    int current_window = -1;
    uint8_t bitmap[32] = {0};
    int max_bit_in_window = -1;
    
    for (int i = 0; i < type_count; i++) {
        uint16_t code = codes[i];
        if (code == 0) continue;
        int window = code / 256;
        int bit = code % 256;
        
        if (window != current_window) {
            if (current_window != -1) {
                size_t map_len = (max_bit_in_window / 8) + 1;
                if (*offset + 2 + map_len > max_res_len) return -1;
                res[(*offset)++] = current_window;
                res[(*offset)++] = (uint8_t)map_len;
                memcpy(&res[*offset], bitmap, map_len);
                *offset += map_len;
            }
            current_window = window;
            memset(bitmap, 0, sizeof(bitmap));
            max_bit_in_window = bit;
        } else {
            if (bit > max_bit_in_window) max_bit_in_window = bit;
        }
        bitmap[bit / 8] |= (1 << (7 - (bit % 8)));
    }
    
    if (current_window != -1) {
        size_t map_len = (max_bit_in_window / 8) + 1;
        if (*offset + 2 + map_len > max_res_len) return -1;
        res[(*offset)++] = current_window;
        res[(*offset)++] = (uint8_t)map_len;
        memcpy(&res[*offset], bitmap, map_len);
        *offset += map_len;
    }
    
    return 0;
}

// 追加するヘルパー関数
static int write_char_string(uint8_t *res, size_t max_res_len, uint16_t *offset, const char *str) {
    size_t len = strlen(str);
    /* RFC 1035 s3.3: a <character-string> is at most 255 octets (review low L4 dns_wire.c [9]: it used to be cut) */
    if (len > 255) return -1;
    if (*offset + 1 + len > max_res_len) return -1;
    res[(*offset)++] = (uint8_t)len;
    memcpy(&res[*offset], str, len);
    *offset += len;
    return 0;
}

static double parse_double_c(const char *s, char **endptr) {
    if (!s) {
        if (endptr) *endptr = NULL;
        return 0.0;
    }
    while (isspace((unsigned char)*s)) s++;
    int sign = 1;
    if (*s == '-') {
        sign = -1;
        s++;
    } else if (*s == '+') {
        s++;
    }
    double int_part = 0.0;
    bool has_digits = false;
    while (isdigit((unsigned char)*s)) {
        has_digits = true;
        int_part = int_part * 10.0 + (*s - '0');
        s++;
    }
    double frac_part = 0.0;
    double divisor = 1.0;
    if (*s == '.') {
        s++;
        while (isdigit((unsigned char)*s)) {
            has_digits = true;
            frac_part = frac_part * 10.0 + (*s - '0');
            divisor *= 10.0;
            s++;
        }
    }
    if (!has_digits) {
        if (endptr) *endptr = (char *)s;
        return 0.0;
    }
    double val = (int_part + (frac_part / divisor)) * sign;
    if (*s == 'm' || *s == 'M') {
        s++; // LOC record altitude/size optional 'm' suffix
    }
    if (endptr) *endptr = (char *)s;
    return val;
}

static int loc_parse_coord(char *const *rdata, int rdata_count, int *idx, double *out_seconds, char *dir_out) {
    double parts[3] = {0, 0, 0};
    int n = 0;
    while (n < 3 && *idx < rdata_count) {
        char *endptr;
        double v = parse_double_c(rdata[*idx], &endptr);
        if (endptr == rdata[*idx] || *endptr != '\0') break; // 数値でなければ方角トークンとみなす
        parts[n++] = v;
        (*idx)++;
    }
    if (n == 0) return -1; // 度は必須
    if (*idx >= rdata_count) return -1; // 方角が無い
    char d = (char)toupper((unsigned char)rdata[*idx][0]);
    if (d != 'N' && d != 'S' && d != 'E' && d != 'W') return -1;
    (*idx)++;
    *dir_out = d;
    *out_seconds = parts[0] * 3600.0 + parts[1] * 60.0 + parts[2];
    return 0;
}

static const uint64_t loc_poweroften[10] = {
    1, 10, 100, 1000, 10000, 100000, 1000000, 10000000, 100000000, 1000000000
};

/* RFC 1876 s3: SIZE / HORIZ PRE / VERT PRE are 0 .. 90000000.00 m (9e9 cm, more than a uint32); the caller checks the
 * range first (loc_precsize_ok) */
static uint8_t loc_encode_precsize(double meters) {
    if (meters < 0) meters = 0;
    uint64_t cm = (uint64_t)llround(meters * 100.0);
    int exponent;
    for (exponent = 0; exponent < 9; exponent++) {
        if (cm < loc_poweroften[exponent + 1]) break;
    }
    uint64_t mantissa = cm / loc_poweroften[exponent];
    if (mantissa > 9) mantissa = 9;
    return (uint8_t)((mantissa << 4) | exponent);
}

/* RFC 1876 s3 (as BIND loc_29.c): size, horizontal and vertical precision are 0.00 .. 90000000.00 m */
static bool loc_precsize_ok(double meters) {
    double cm = meters * 100.0;
    return cm >= 0.0 && cm <= 9000000000.0 + 0.5;
}

/* RFC 1876 s3: altitude is -100000.00 .. 42849672.95 m, i.e. 0 .. 4294967295 after the +100000.00 m offset */
static bool loc_altitude_ok(double meters) {
    double cm = meters * 100.0;
    return cm >= -10000000.0 - 0.5 && cm <= 4284967295.0 + 0.5;
}


static int decode_b64_buffer(const char *b64, size_t b64_len, uint8_t *res, size_t max_res_len, size_t *offset);

static int decode_concat_b64_rdata(char *const *fields, int count, uint8_t *res,
                                    size_t max_res_len, size_t *offset) {
    if (!fields || !res || !offset || *offset > max_res_len) return -1;
    /* ML-DSA-44 の RRSIG 署名 (2420 オクテット = base64 3228 文字) のように 2 KiB を超える値もあるので、
     * スタックに収まらない長さはヒープで連結する (上限は RDATA 最大長 65535 オクテットの base64 長)。 */
    char stack_b64[2048];
    size_t total = 0;
    for (int i = 0; i < count; i++) {
        total += strlen(fields[i]);
        if (total > 87384) return -1;
    }
    char *b64 = (total < sizeof(stack_b64)) ? stack_b64 : malloc(total + 1);
    if (!b64) return -1;
    size_t b64_len = 0;
    b64[0] = '\0';
    for (int i = 0; i < count; i++) {
        size_t flen = strlen(fields[i]);
        memcpy(b64 + b64_len, fields[i], flen);
        b64_len += flen;
        b64[b64_len] = '\0';
    }
    int rc = decode_b64_buffer(b64, b64_len, res, max_res_len, offset);
    if (b64 != stack_b64) free(b64);
    return rc;
}

static int decode_b64_buffer(const char *b64, size_t b64_len, uint8_t *res, size_t max_res_len, size_t *offset) {
    /* b64_len must be a non-zero multiple of 4 (a well-formed base64 quantum
     * count). Otherwise EVP_DecodeBlock's returned length can legitimately be
     * smaller than the trailing '=' padding count below (e.g. b64_len==2 with
     * a trailing '=' yields declen==0, padding==1), which would underflow
     * (declen - padding) to a negative int that then wraps to a huge size_t
     * when added to *offset, corrupting all bound checks that follow. */
    if (b64_len == 0 || (b64_len % 4) != 0) return -1;
    /* '=' only as the padding of the last quantum: BIND 9.20 isc_base64_tobuffer() takes no base64 after it ("AQ== AQ==": extra input text), and
     * EVP_DecodeBlock() would decode such a quantum as zero octets inside the RDATA */
    for (size_t i = 0; i + 2 < b64_len; i++)
        if (b64[i] == '=') return -1;
    if (b64[b64_len - 2] == '=' && b64[b64_len - 1] != '=') return -1;
    /* EVP_DecodeBlock() writes 3 octets per quantum including the zero octets standing for '=' padding. Those
     * octets are not part of the RDATA, so the room check must use the exact length (up to 2 less), or an RR
     * that fits exactly is rejected. The last quantum goes through a 3-octet scratch buffer so nothing is
     * written beyond *offset + exact length. */
    int padding = (b64[b64_len - 1] == '=') + (b64[b64_len - 2] == '=');
    size_t exact = (b64_len / 4) * 3 - (size_t)padding;
    if (*offset + exact > max_res_len) return -1;
    size_t head = b64_len - 4, written = 0;
    if (head > 0) {
        int hlen = EVP_DecodeBlock(&res[*offset], (const unsigned char *)b64, head);
        if (hlen < 0 || (size_t)hlen != head / 4 * 3) return -1;
        written = (size_t)hlen;
    }
    unsigned char tail[3];
    int tlen = EVP_DecodeBlock(tail, (const unsigned char *)b64 + head, 4);
    if (tlen != 3) return -1;
    memcpy(&res[*offset + written], tail, (size_t)(3 - padding));
    *offset += exact;
    return 0;
}

/* one token of hex digits, an even number of them and nothing else, as BIND 9.20 isc_hex_decodestring() takes the NSEC3 / NSEC3PARAM salt and the HIP
 * HIT ("bad hex encoding"; hex_decode() skips other characters and drops a last odd digit).  The octets, or (size_t)-1 */
static size_t hex_token_strict(const char *hex, uint8_t *out, size_t out_cap) {
    const size_t n = strlen(hex);
    if (n % 2) return (size_t)-1;
    for (size_t i = 0; i < n; i++)
        if (!isxdigit((unsigned char)hex[i])) return (size_t)-1;
    return hex_decode(hex, out, out_cap);
}

bool dns_rrtype_from_text(const char *s, uint16_t *out) {
    if (!s || !*s) return false;
    const bool digits = strspn(s, "0123456789") == strlen(s);
    if (digits || (strncasecmp(s, "TYPE", 4) == 0 && s[4] && strlen(s) <= 9 && strspn(s + 4, "0123456789") == strlen(s + 4))) {
        const char *d = digits ? s : s + 4;
        if (strlen(d) > 5) return false;
        const unsigned long v = strtoul(d, NULL, 10);
        if (v > 65535) return false;
        *out = (uint16_t)v;
        return true;
    }
    *out = get_type_code(s);
    return *out != 0;
}

static int decode_concat_hex_rdata(char *const *fields, int count, uint8_t *res,
                                    size_t max_res_len, size_t *offset) {
    if (!fields || !res || !offset || *offset > max_res_len) return -1;
    /* review utils [3]: the hex of DS / CDS / SSHFP / TLSA / SMIMEA / ZONEMD is an even number of hex digits (RFC 4034
     * 5.3, RFC 4255 3.2, RFC 6698 2.2, RFC 8976 2.3): a typo is an error, as in BIND, not a digest that is quietly
     * cut (hex_decode skips other characters and drops an odd digit).
     * review low L4 dns_wire.c [8]: the fields are decoded one by one (the nibble of an odd-length field is carried
     * into the next), so a full certificate (TLSA 0 0 0, over 1 KiB) is not limited by a scratch buffer */
    size_t pos = *offset;
    int high = -1;
    for (int i = 0; i < count; i++) {
        for (const char *p = fields[i]; *p; p++) {
            if (!isxdigit((unsigned char)*p)) return -1;
            int v = hex_char_to_val(*p);
            if (high < 0) { high = v; continue; }
            if (pos >= max_res_len) return -1;
            res[pos++] = (uint8_t)((high << 4) | v);
            high = -1;
        }
    }
    if (high >= 0) return -1;
    *offset = pos;
    return 0;
}

/* ---- SVCB / HTTPS SvcParams in presentation form (RFC 9460 section 2.1, Appendix A) ---- */

/* The value of a SvcParam (the text after '=') is a char-string: contiguous, or quoted (RFC 9460 Appendix A).  [*b, *e): the characters
 * inside the quotes or the token as it is; -1: a quote that does not close at the end */
static int svc_value_span(const char *v, const char **b, const char **e) {
    size_t n = strlen(v);
    if (n && v[0] == '"') {
        if (n < 2 || v[n - 1] != '"' || dns_char_is_escaped(v, n - 1)) return -1;
        *b = v + 1;
        *e = v + n - 1;
    } else {
        *b = v;
        *e = v + n;
    }
    return 0;
}

/* The next octet of a char-string (RFC 9460 Appendix A, RFC 1035 5.1): a plain character (*raw), "\" and a non-digit, or "\DDD" with DDD a
 * dec-octet 000-255.  1: an octet in *c, 0: the end, -1: a bad escape ("\1a", "\256", a "\" at the end; BIND: syntax error) */
static int svc_dec_next(const char **p, const char *end, uint8_t *c, bool *raw) {
    const char *s = *p;
    if (s >= end) return 0;
    *raw = *s != '\\';
    if (*raw) {
        *c = (uint8_t)*s;
        *p = s + 1;
        return 1;
    }
    if (end - s < 2) return -1;
    if (!isdigit((unsigned char)s[1])) {
        *c = (uint8_t)s[1];
        *p = s + 2;
        return 1;
    }
    if (end - s < 4 || !isdigit((unsigned char)s[2]) || !isdigit((unsigned char)s[3])) return -1;
    int v = (s[1] - '0') * 100 + (s[2] - '0') * 10 + (s[3] - '0');
    if (v > 255) return -1;
    *c = (uint8_t)v;
    *p = s + 4;
    return 1;
}

/* The SvcParamKey of n characters at s: its number, -1 if it is none.  A registered name (RFC 9460 section 14.3.2; lower case, the ABNF of
 * section 2.1), or "keyNNNNN" without leading zeros (*raw: its value is the wire form).  ci: the names of the mandatory list, which BIND 9.20
 * takes in any case */
static long svc_key_from_name(const char *s, size_t n, bool ci, bool *raw) {
    static const char *const names[] = { "mandatory", "alpn", "no-default-alpn", "port", "ipv4hint", "ech", "ipv6hint", "dohpath" };   /* (+ RFC 9461 5; the names BIND 9.20 does not know, ohttp and tls-supported-groups, are key8 and key9 in the canonical text: svc_pdns_only_key()) */
    *raw = false;
    for (size_t k = 0; k < sizeof(names) / sizeof(names[0]); k++)
        if (strlen(names[k]) == n && (ci ? strncasecmp(names[k], s, n) : strncmp(names[k], s, n)) == 0) return (long)k;
    if (n < 4 || n > 8 || (ci ? strncasecmp(s, "key", 3) : strncmp(s, "key", 3)) != 0) return -1;
    if (s[3] == '0' && n > 4) return -1;   /* "key01" (BIND: syntax error) */
    long v = 0;
    for (size_t k = 3; k < n; k++) {
        if (s[k] < '0' || s[k] > '9') return -1;
        v = v * 10 + (s[k] - '0');
    }
    if (v > 65535) return -1;
    *raw = true;
    return v;
}

/* the octets of a SvcParamValue (the text after '='); -1: not a char-string, or more than cap octets */
static int svc_value_octets(const char *v, uint8_t *out, size_t cap, size_t *len) {
    const char *p, *end;
    *len = 0;
    if (svc_value_span(v, &p, &end) != 0) return -1;
    for (;;) {
        uint8_t c;
        bool raw;
        int r = svc_dec_next(&p, end, &c, &raw);
        if (r == 0) return 0;
        if (r < 0 || (raw && c == '"') || *len >= cap) return -1;
        out[(*len)++] = c;
    }
}

/* the next item of a simple-comma-separated list (RFC 9460 Appendix A.1: no empty item, no "\"), NUL-terminated in item */
static int svc_simple_item(const uint8_t *v, size_t vlen, size_t *pos, char *item, size_t cap) {
    size_t n = 0;
    while (*pos < vlen && v[*pos] != ',') {
        uint8_t c = v[(*pos)++];
        if (c == '\0' || c == '\\' || n + 1 >= cap) return -1;
        item[n++] = (char)c;
    }
    if (n == 0) return -1;
    item[n] = '\0';
    if (*pos < vlen && ++*pos == vlen) return -1;   /* a ',' at the end */
    return 0;
}

/* where the canonical text goes: out (cap with the NUL), or compared with cmp */
typedef struct {
    char *out;
    size_t cap;
    const char *cmp;
    size_t n;
    bool bad;
} svc_emit_t;

static void svc_put(svc_emit_t *e, char ch) {
    if (e->bad) return;
    if (e->cmp) {
        if (e->cmp[e->n] != ch) e->bad = true;   /* (ch is never NUL: a shorter cmp stops here) */
    } else if (e->n + 1 >= e->cap) {
        e->bad = true;
    } else {
        e->out[e->n] = ch;
    }
    e->n++;
}

/* an octet that a bare token can hold as it is (the zone-file lexer reads none of these as something else) */
static bool svc_bare_ok(uint8_t c) { return c > 0x20 && c < 0x7F && !strchr("\"\\;()$@{}", c); }

/* one octet of a value: as it is when the value is bare, else inside the quotes with \" \\ and \DDD for the octets that need it */
static void svc_put_octet(svc_emit_t *e, uint8_t c, bool bare) {
    if (bare) {
        svc_put(e, (char)c);
    } else if (c == '"' || c == '\\') {
        svc_put(e, '\\');
        svc_put(e, (char)c);
    } else if (c < 0x20 || c >= 0x7F) {
        svc_put(e, '\\');
        svc_put(e, (char)('0' + c / 100));
        svc_put(e, (char)('0' + c / 10 % 10));
        svc_put(e, (char)('0' + c % 10));
    } else {
        svc_put(e, (char)c);
    }
}

/* The SvcParamKeys that PowerDNS 5.1 writes by name and BIND 9.20 does not know (named-checkzone: "syntax error"): ohttp (RFC 9540 4, key 8) and
 * tls-supported-groups (draft-ietf-tls-key-share-prediction-05 3, key 9; PowerDNS svc-records.cc).  The canonical text has them as key8 and
 * key9="<wire form>", which BIND reads and named-compilezone writes; dns_svcparam_pdns() writes the names again for the PowerDNS content.
 * n characters at s, in any case in a mandatory list (as svc_key_from_name() takes the names there); -1: none of them */
static int svc_pdns_only_key(const char *s, size_t n, bool ci) {
    if (n == 5 && (ci ? strncasecmp(s, "ohttp", 5) : strncmp(s, "ohttp", 5)) == 0) return 8;
    if (n == 20 && (ci ? strncasecmp(s, "tls-supported-groups", 20) : strncmp(s, "tls-supported-groups", 20)) == 0) return 9;
    return -1;
}

/* "=" and the value of tls-supported-groups=29,23 as key9 has it: draft-ietf-tls-key-share-prediction-05 3.1, "a non-empty comma-separated list" of
 * decimal numbers 0-65535 (no escape: the caller refused one), each the two octets of a TLS NamedGroup in network byte order ("29,23" is 001d0017).
 * [b, end): the characters of the value.  A repeated number is refused by svcb_params_check() on the wire form */
static const char *svc_canon_groups(const char *b, const char *end, svc_emit_t *e) {
    bool bare = true;
    for (int pass = 0; pass < 2; pass++) {
        if (pass == 1) {
            svc_put(e, '=');
            if (!bare) svc_put(e, '"');
        }
        for (const char *p = b; p < end;) {
            unsigned long v = 0;
            size_t d = 0;
            for (; p < end && *p >= '0' && *p <= '9'; p++, d++)
                if (d < 5) v = v * 10 + (unsigned long)(*p - '0');
            if (d == 0 || d > 5 || v > 65535 || (p < end && (*p != ',' || p + 1 == end)))
                return "tls-supported-groups value is not a comma-separated list of numbers 0-65535 (draft-ietf-tls-key-share-prediction-05 3.1)";
            if (p < end) p++;   /* the ',' */
            const uint8_t o[2] = { (uint8_t)(v >> 8), (uint8_t)(v & 0xFF) };
            for (int k = 0; k < 2; k++) {
                if (pass == 0 && !svc_bare_ok(o[k])) bare = false;
                if (pass == 1) svc_put_octet(e, o[k], bare);
            }
        }
    }
    if (!bare) svc_put(e, '"');
    return NULL;
}

static const char *svc_canon(const char *tok, svc_emit_t *e) {
    const char *eq = strchr(tok, '=');
    size_t klen = eq ? (size_t)(eq - tok) : strlen(tok);
    if (klen == 0 || klen > 63) return "SvcParamKey is not 1-63 characters (RFC 9460 2.1)";
    for (size_t i = 0; i < klen; i++)
        if (!((tok[i] >= 'a' && tok[i] <= 'z') || (tok[i] >= '0' && tok[i] <= '9') || tok[i] == '-'))
            return "SvcParamKey is not lower case letters, digits and '-' (RFC 9460 2.1)";
    const int pk = svc_pdns_only_key(tok, klen, false);
    if (pk >= 0) {
        svc_put(e, 'k');
        svc_put(e, 'e');
        svc_put(e, 'y');
        svc_put(e, (char)('0' + pk));
    } else {
        for (size_t i = 0; i < klen; i++) svc_put(e, tok[i]);
    }
    if (!eq) return NULL;
    /* BIND 9.20 refuses an escape in the values of these keys, and so does RFC 9460 7.3 for the address hints (and
     * draft-ietf-tls-key-share-prediction-05 3.1 for tls-supported-groups): then the value is printable ASCII without '"' or '\' and its
     * canonical text has no escape either */
    static const char *const plain_keys[] = { "mandatory", "no-default-alpn", "port", "ipv4hint", "ipv6hint", "ech", "tls-supported-groups" };
    bool plain = false;
    for (size_t k = 0; k < sizeof(plain_keys) / sizeof(plain_keys[0]); k++)
        if (strlen(plain_keys[k]) == klen && strncmp(plain_keys[k], tok, klen) == 0) plain = true;
    /* ech: base64 with blanks inside, which BIND 9.20 skips (a tab and a CR too: ech="AE<TAB>AB" is ech=AEAB; BIND refuses VT, FF and a line break); the canonical text leaves them out */
    const bool ech = klen == 3 && strncmp(tok, "ech", 3) == 0;
    const char *b, *end, *p;
    if (svc_value_span(eq + 1, &b, &end) != 0) return "a quoted SvcParamValue does not end with its closing '\"'";
    size_t n = 0;
    bool bare = true;
    uint8_t c;
    bool raw;
    int r;
    for (p = b; (r = svc_dec_next(&p, end, &c, &raw)) != 0; n++) {
        if (r < 0) return "bad escape in a SvcParamValue (RFC 9460 Appendix A: \\DDD is a decimal number from 000 to 255)";
        if (raw && c == '"') return "a '\"' inside a SvcParamValue (RFC 9460 Appendix A: only key=\"value\" is quoted; BIND: unexpected token)";
        if (ech && raw && (c == ' ' || c == '\t' || c == '\r')) {
            n--;   /* (not an octet of the value; the loop counts it: n wraps to (size_t)-1 and back, which is defined) */
            continue;
        }
        if (plain && (!raw || c < 0x20 || c >= 0x7F || c == '"' || c == '\\'))
            return "an escape in the value of mandatory, no-default-alpn, port, ipv4hint, ipv6hint, ech or tls-supported-groups (RFC 9460 7.3; BIND: syntax error)";
        if (!svc_bare_ok(c)) bare = false;
    }
    if (n == 0) return NULL;   /* "key=" and "key=\"\"" are the key alone: "the value is interpreted as empty" (RFC 9460 2.1) */
    if (pk == 9) return svc_canon_groups(b, end, e);
    svc_put(e, '=');
    if (!bare) svc_put(e, '"');
    if (klen == 9 && strncmp(tok, "mandatory", 9) == 0) {
        /* the keys of the list (no escape in it: the octets are the characters), ohttp and tls-supported-groups as key8 and key9 */
        for (p = b; p < end;) {
            const char *comma = memchr(p, ',', (size_t)(end - p));
            const char *ie = comma ? comma : end;
            const int ik = svc_pdns_only_key(p, (size_t)(ie - p), true);
            if (ik >= 0) {
                svc_put(e, 'k');
                svc_put(e, 'e');
                svc_put(e, 'y');
                svc_put(e, (char)('0' + ik));
            } else {
                for (const char *q = p; q < ie; q++) svc_put_octet(e, (uint8_t)*q, bare);
            }
            if (!comma) break;
            svc_put(e, ',');
            p = comma + 1;
        }
    } else {
        for (p = b; svc_dec_next(&p, end, &c, &raw) == 1;) {
            if (ech && raw && (c == ' ' || c == '\t' || c == '\r')) continue;
            svc_put_octet(e, c, bare);
        }
    }
    if (!bare) svc_put(e, '"');
    return NULL;
}

size_t dns_svcparam_pdns(const char *canon, char *out, size_t cap) {
    const char *eq = strchr(canon, '=');
    const size_t klen = eq ? (size_t)(eq - canon) : strlen(canon);
    size_t n = 0;
#define SVC_PDNS_ADD(s, l) do { if (n + (l) >= cap) return (size_t)-1; memcpy(out + n, (s), (l)); n += (l); } while (0)
    if (klen == 4 && strncmp(canon, "key8", 4) == 0) {
        SVC_PDNS_ADD("ohttp", 5);
        if (eq) SVC_PDNS_ADD(eq, strlen(eq));   /* (a value: refused before it gets here, svcb_params_check()) */
    } else if (klen == 4 && strncmp(canon, "key9", 4) == 0) {
        /* PowerDNS 5.1 reads the value of key9 as tls-supported-groups reads it (rcpgenerator.cc), a list of numbers: stream pairs of wire octets
         * directly so there is no artificial length cap (L-1) */
        const char *p, *end;
        if (!eq || svc_value_span(eq + 1, &p, &end) != 0) return (size_t)-1;
        SVC_PDNS_ADD("tls-supported-groups=", 21);
        size_t groups = 0;
        for (;;) {
            uint8_t hi = 0, lo = 0;
            bool raw = false;
            int r1 = svc_dec_next(&p, end, &hi, &raw);
            if (r1 == 0) break;
            if (r1 < 0 || (raw && hi == '"')) return (size_t)-1;
            int r2 = svc_dec_next(&p, end, &lo, &raw);
            if (r2 != 1 || (raw && lo == '"')) return (size_t)-1;
            char num[8];
            const int w = snprintf(num, sizeof(num), "%s%u", groups ? "," : "", (unsigned)((hi << 8) | lo));
            SVC_PDNS_ADD(num, (size_t)w);
            groups++;
        }
        if (groups == 0) return (size_t)-1;
    } else if (klen == 9 && strncmp(canon, "mandatory", 9) == 0 && eq) {
        /* the names in the list, as PowerDNS writes them (SvcParam::keyToString()) */
        SVC_PDNS_ADD("mandatory=", 10);
        for (const char *p = eq + 1; *p;) {
            const size_t il = strcspn(p, ",");
            if (il == 4 && strncmp(p, "key8", 4) == 0) SVC_PDNS_ADD("ohttp", 5);
            else if (il == 4 && strncmp(p, "key9", 4) == 0) SVC_PDNS_ADD("tls-supported-groups", 20);
            else SVC_PDNS_ADD(p, il);
            p += il;
            if (*p == ',') {
                SVC_PDNS_ADD(",", 1);
                p++;
            }
        }
    } else {
        SVC_PDNS_ADD(canon, strlen(canon));
    }
#undef SVC_PDNS_ADD
    out[n] = '\0';
    return n;
}

size_t dns_svcparam_canon(const char *tok, char *out, size_t cap, const char **why) {
    svc_emit_t e = { out, cap, NULL, 0, false };
    const char *w = cap ? svc_canon(tok, &e) : "no room";
    if (!w && e.bad) w = "SvcParam is too long";
    if (why) *why = w;
    if (w) return (size_t)-1;
    out[e.n] = '\0';
    return e.n;
}

bool dns_svcparam_pdns_name(const char *tok) {
    const char *eq = strchr(tok, '=');
    const size_t klen = eq ? (size_t)(eq - tok) : strlen(tok);
    if (svc_pdns_only_key(tok, klen, false) >= 0) return true;
    if (!eq || klen != 9 || strncmp(tok, "mandatory", 9) != 0) return false;
    for (const char *p = eq + 1, *v = p; ; p++) {   /* (a quoted list: the quote is no part of a key name) */
        if (*p == ',' || *p == '\0' || *p == '"') {
            if (p > v && svc_pdns_only_key(v, (size_t)(p - v), true) >= 0) return true;
            if (*p == '\0') return false;
            v = p + 1;
        }
    }
}

bool dns_svcparam_is_canon(const char *s) {
    svc_emit_t e = { NULL, 0, s, 0, false };
    return svc_canon(s, &e) == NULL && !e.bad && s[e.n] == '\0';
}

// RFC非公式だがBIND由来の事実上標準的なTTL表記(w/d/h/m/s)をパースする。
// 例: "1h30m", "2D", "1W", "90" (単位なしは秒として扱う)
uint32_t parse_ttl_value(const char *ttl_str) {
    if (!ttl_str || !*ttl_str) return 3600;

    // 純粋な数字のみの場合は従来通り10進数として扱う(高速経路 + 後方互換)
    bool all_digits = true;
    for (const char *p = ttl_str; *p; p++) {
        if (!isdigit((unsigned char)*p)) { all_digits = false; break; }
    }
    if (all_digits) {
        uint64_t v = strtoull(ttl_str, NULL, 10);
        // RFC 8767 §4: 最上位ビットの立った値は正の値として扱い、2147483647 に丸める (O-14。エンコーダーと同じ)
        if (v > 2147483647ULL) v = 2147483647ULL;
        return (uint32_t)v;
    }

    uint64_t total = 0;
    const char *p = ttl_str;
    while (*p) {
        char *endptr = NULL;
        unsigned long long num = strtoull(p, &endptr, 10);
        if (endptr == p) return 3600; // 数字が続かない不正な表記 -> デフォルトへフォールバック
        uint64_t multiplier = 1;
        if (*endptr) {
            switch (tolower((unsigned char)*endptr)) {
                case 's': multiplier = 1; break;
                case 'm': multiplier = 60; break;
                case 'h': multiplier = 3600; break;
                case 'd': multiplier = 86400; break;
                case 'w': multiplier = 604800; break;
                default: return 3600; // 未知の単位文字 -> デフォルトへフォールバック
            }
            endptr++;
        }
        if (num > 2147483647ULL / multiplier || total > 2147483647ULL) total = 2147483648ULL; // 桁あふれさせない
        else total += (uint64_t)num * multiplier;
        p = endptr;
    }
    // RFC 8767 §4: 2147483647 に丸める (O-14)
    if (total > 2147483647ULL) total = 2147483647ULL;
    return (uint32_t)total;
}

bool parse_ttl_strict(const char *ttl_str, uint64_t max, uint32_t *out) {
    /* BIND 9.20 lib/dns/ttl.c bind_ttl(): at most 63 characters; w/d/h/m/s units in either case; a number without a unit is accepted only
     * when nothing was read before it ("30", but not "1h30"); any other character is a syntax error; above 0xffffffff is a range error */
    if (!ttl_str || !*ttl_str || max > 0xFFFFFFFFULL || strlen(ttl_str) > 63) return false;
    uint64_t total = 0;
    bool seen_unit = false;
    const char *p = ttl_str;
    while (*p) {
        if (!isdigit((unsigned char)*p)) return false;    /* no sign, no blank, no unit without a number */
        uint64_t num = 0;
        while (isdigit((unsigned char)*p)) {
            num = num * 10 + (uint64_t)(*p - '0');
            if (num > max) return false;                    /* also keeps num * multiplier below 2^64 */
            p++;
        }
        uint64_t multiplier = 1;
        if (*p) {
            switch (tolower((unsigned char)*p)) {
                case 's': multiplier = 1; break;
                case 'm': multiplier = 60; break;
                case 'h': multiplier = 3600; break;
                case 'd': multiplier = 86400; break;
                case 'w': multiplier = 604800; break;
                default: return false;
            }
            p++;
            seen_unit = true;
        } else if (seen_unit) {
            return false;                                    /* "1h30": a plain number after a unit */
        }
        total += num * multiplier;
        if (total > max) return false;
    }
    *out = (uint32_t)total;
    return true;
}

/* The serial of a SOA record as BIND 9.20 reads it from text (lib/dns/rdata/generic/soa_6.c fromtext_soa(): isc_lex_getmastertoken() with
 * isc_tokentype_number, then uint32_tobuffer()).  The lexer returns a number token only for a run of decimal digits that ends at a delimiter
 * (isc_lex_gettoken lexstate_number); a sign, a unit letter, a hex prefix or any other character makes it a string and the field is
 * ISC_R_BADNUMBER; a value that does not fit 32 bits is ISC_R_RANGE (isc_parse_uint32); a missing field is ISC_R_UNEXPECTEDEND.  So: one or
 * more digits (leading zeros allowed), 0..4294967295.  *err says which: 0 = ok, 1 = not a number (empty included), 2 = out of range. */
bool parse_soa_serial_strict(const char *s, uint32_t *out, int *err) {
    int dummy;
    if (!err) err = &dummy;
    *err = 1;
    if (!s || !*s) return false;
    uint64_t v = 0;
    for (const char *p = s; *p; p++) {
        if (!isdigit((unsigned char)*p)) return false;
        if (v <= 0xFFFFFFFFULL) v = v * 10 + (uint64_t)(*p - '0');   /* stops growing once it is out of range: no overflow */
    }
    if (v > 0xFFFFFFFFULL) {
        *err = 2;
        return false;
    }
    *err = 0;
    if (out) *out = (uint32_t)v;
    return true;
}

/* RFC 6742 2.3/2.4: the NID/L64 identifier is written like the low 64 bits of an IPv6 address - four
 * ':'-separated groups of 1-4 hex digits, no leading zeros required (both "14:4f01:0:1" and "0014:4f01:0000:0001"
 * denote the same 8 bytes). Returns true and fills node_id[8] on success. */
static bool parse_nid_identifier(const char *s, uint8_t node_id[8]) {
    unsigned groups[4];
    for (int g = 0; g < 4; g++) {
        const char *start = s;
        int ndig = 0;
        unsigned val = 0;
        while (isxdigit((unsigned char)*s)) {
            val = (val << 4) | (unsigned)hex_char_to_val(*s);
            s++; ndig++;
            if (ndig > 4) return false;
        }
        if (ndig == 0 || s == start) return false;
        groups[g] = val;
        if (g < 3) {
            if (*s != ':') return false;
            s++;
        }
    }
    if (*s != '\0') return false;
    for (int g = 0; g < 4; g++) { node_id[g * 2] = (uint8_t)(groups[g] >> 8); node_id[g * 2 + 1] = (uint8_t)groups[g]; }
    return true;
}

int serialize_dns_record(uint8_t *res, size_t max_res_len, uint16_t *offset_ptr, const dns_record_t *rec, compress_ctx_t *comp_ctx, const char *owner_name, uint32_t override_ttl) {
    uint16_t offset = *offset_ptr;
    uint16_t rec_type = rec->type_code;

    /* Defense in depth: meta-types (OPT/TKEY/TSIG/IXFR/AXFR/MAILB/MAILA/ANY,
     * and NXNAME per RFC 9824) must never be put on the wire as a stored
     * RRset. dns_zone_parser.c already refuses to load such a record, but
     * this is the single chokepoint shared by normal answers (via
     * dns_query_engine.c) and zone transfers (via dns_axfr_ixfr.c), so it
     * is rejected here too in case a meta-type record ever reaches this
     * function through another path (e.g. dynamic update). Serving one of
     * these to a compliant secondary such as BIND or NSD causes the
     * transfer to be rejected with FORMERR. */
    if (is_meta_rrtype(rec_type)) {
        return -1;
    }

    if ((size_t)offset + DNS_HEADER_SIZE > max_res_len) return -1; // TC bit needed

    if (!owner_name && rec->name_wire) {
        if (!comp_ctx) {
            if ((size_t)(offset + rec->name_wire_len) > max_res_len) return -1;
            memcpy(&res[offset], rec->name_wire, rec->name_wire_len);
            offset += rec->name_wire_len;
        } else {
            if (compress_name(res, &offset, rec->name_wire, comp_ctx, max_res_len) != 0) {
                return -1;
            }
        }
    } else {
        if (write_dns_name_str(res, &offset, owner_name ? owner_name : rec->name, comp_ctx, max_res_len) != 0) {
            return -1;
        }
    }

    if ((size_t)offset + 10 > max_res_len) return -1;

    res[offset++] = rec_type >> 8; res[offset++] = rec_type & 0xFF;
    uint16_t class_val = rec->class_val;
    if (class_val == 0) {
        class_val = 1;
        if (rec->class_str) {
            if (strcasecmp(rec->class_str, "CH") == 0) class_val = 3;
            else if (strcasecmp(rec->class_str, "NONE") == 0) class_val = 254;
            else if (strcasecmp(rec->class_str, "ANY") == 0) class_val = 255;
        }
    }
    res[offset++] = class_val >> 8; res[offset++] = class_val & 0xFF;
    
    uint32_t ttl = rec->ttl_value;
    if (ttl == 0 && rec->ttl && *rec->ttl) {
        ttl = parse_ttl_value(rec->ttl);
    }
    /* RFC 8767 §4 (RFC 1035 §3.2.1/§4.1.3 と RFC 2181 §8 を改訂): 最上位ビットの立った TTL は 0 ではなく
     * 正の値として扱う。ゾーンファイルのパーサ (parse_ttl_value) と同じく 2147483647 に丸める (O-14)。 */
    if (ttl > 0x7FFFFFFF) ttl = 0x7FFFFFFF;
    if (override_ttl != 0xFFFFFFFF && override_ttl < ttl) ttl = override_ttl;
    
    res[offset++] = ttl >> 24; res[offset++] = (ttl >> 16) & 0xFF; res[offset++] = (ttl >> 8) & 0xFF; res[offset++] = ttl & 0xFF;

    uint16_t rdlength_idx = offset;
    offset += 2; // reserve for rdlength

    if (rec->generic_data != NULL || rec->class_val == DNS_CLASS_KARIDNS_EXT) {
        if (rec->generic_len > 0) {
            if ((size_t)offset + rec->generic_len > max_res_len) return -1;
            if (rec->generic_data) memcpy(&res[offset], rec->generic_data, rec->generic_len);
            offset += rec->generic_len;
        }
    } else {
        switch (rec_type) {
            case 1: { // A
                if (rec->rdata_count == 0) return -1;
                if ((size_t)offset + 4 > max_res_len) return -1;
                if (rec->is_cached) {
                    memcpy(&res[offset], &rec->cache.a.addr.s_addr, 4);
                } else {
                    struct in_addr addr;
                    if (inet_pton(AF_INET, rec->rdata[0], &addr) != 1) return -1;
                    memcpy(&res[offset], &addr.s_addr, 4);
                }
                offset += 4;
                break;
            }
            case 28: { // AAAA
                if (rec->rdata_count == 0) return -1;
                if ((size_t)offset + 16 > max_res_len) return -1;
                if (rec->is_cached) {
                    memcpy(&res[offset], &rec->cache.aaaa.addr.s6_addr, 16);
                } else {
                    struct in6_addr addr;
                    if (inet_pton(AF_INET6, rec->rdata[0], &addr) != 1) return -1;
                    memcpy(&res[offset], &addr.s6_addr, 16);
                }
                offset += 16;
                break;
            }
            case 2: case 3: case 4: case 5: case 7: case 8: case 9: case 12: { // NS, MD, MF, CNAME, MB, MG, MR, PTR
                if (rec->is_cached && rec->cache.name.wire_name) {
                    if (!comp_ctx) {
                        if ((size_t)offset + rec->cache.name.wire_name_len > max_res_len) return -1;
                        memcpy(&res[offset], rec->cache.name.wire_name, rec->cache.name.wire_name_len);
                        offset += rec->cache.name.wire_name_len;
                    } else {
                        if (compress_name(res, &offset, rec->cache.name.wire_name, comp_ctx, max_res_len) != 0) return -1;
                    }
                    break;
                }
                if (rec->rdata_count == 0) return -1;
                if (write_dns_name_str(res, &offset, rec->rdata[0], comp_ctx, max_res_len) != 0 || (size_t)offset > max_res_len) return -1;
                break;
            }
            case 23: case 39: { // NSAP-PTR (RFC 3597), DNAME (RFC 6672) - 圧縮禁止
                if (rec->is_cached && rec->cache.name.wire_name) {
                    if ((size_t)offset + rec->cache.name.wire_name_len > max_res_len) return -1;
                    memcpy(&res[offset], rec->cache.name.wire_name, rec->cache.name.wire_name_len);
                    offset += rec->cache.name.wire_name_len;
                    break;
                }
                if (rec->rdata_count == 0) return -1;
                /* D17-4: the case as written for every RDATA name (RFC 4343 s2-s4).  RFC 4034 s6.2 item 3 (DNAME is in the
                 * list, NSAP-PTR is not) only matters for the canonical form, dns_canonical_downcase_rdata() */
                long w = write_uncompressed_name_ext(res, offset, max_res_len, rec->rdata[0], false);
                if (w < 0) return -1;
                offset += w;
                break;
            }
            case 15: { // MX
                if (rec->rdata_count < 2) return -1;
                if ((size_t)offset + 2 > max_res_len) return -1;
                uint16_t pref;
                if (rec->is_cached && rec->cache.mx.target_wire) {
                    pref = rec->cache.mx.pref;
                    res[offset++] = pref >> 8; res[offset++] = pref & 0xFF;
                    if (!comp_ctx) {
                        if ((size_t)offset + rec->cache.mx.target_wire_len > max_res_len) return -1;
                        memcpy(&res[offset], rec->cache.mx.target_wire, rec->cache.mx.target_wire_len);
                        offset += rec->cache.mx.target_wire_len;
                    } else {
                        if (compress_name(res, &offset, rec->cache.mx.target_wire, comp_ctx, max_res_len) != 0) return -1;
                    }
                    break;
                }
                const char *target;
                if (rec->is_cached) {
                    pref = rec->cache.mx.pref;
                    target = rec->cache.mx.target;
                } else {
                    if (!parse_u16(rec->rdata[0], &pref)) return -1;
                    target = rec->rdata[1];
                }
                res[offset++] = pref >> 8; res[offset++] = pref & 0xFF;
                if (write_dns_name_str(res, &offset, target, comp_ctx, max_res_len) != 0 || (size_t)offset > max_res_len) return -1;
                break;
            }
            case 33: { // SRV (RFC 2782: 圧縮禁止)
                if (rec->rdata_count < 4) return -1;
                if ((size_t)offset + 6 > max_res_len) return -1;
                if (rec->is_cached && rec->cache.srv.target_wire) {
                    res[offset++] = rec->cache.srv.priority >> 8; res[offset++] = rec->cache.srv.priority & 0xFF;
                    res[offset++] = rec->cache.srv.weight >> 8;   res[offset++] = rec->cache.srv.weight & 0xFF;
                    res[offset++] = rec->cache.srv.port >> 8;     res[offset++] = rec->cache.srv.port & 0xFF;
                    if ((size_t)offset + rec->cache.srv.target_wire_len > max_res_len) return -1;
                    memcpy(&res[offset], rec->cache.srv.target_wire, rec->cache.srv.target_wire_len);
                    offset += rec->cache.srv.target_wire_len;
                    break;
                }
                uint16_t prio, weight, port;
                const char *target;
                if (rec->is_cached) {
                    prio = rec->cache.srv.priority;
                    weight = rec->cache.srv.weight;
                    port = rec->cache.srv.port;
                    target = rec->cache.srv.target;
                } else {
                    if (!parse_u16(rec->rdata[0], &prio) ||
                        !parse_u16(rec->rdata[1], &weight) ||
                        !parse_u16(rec->rdata[2], &port)) return -1;
                    target = rec->rdata[3];
                }
                res[offset++] = prio >> 8; res[offset++] = prio & 0xFF;
                res[offset++] = weight >> 8; res[offset++] = weight & 0xFF;
                res[offset++] = port >> 8; res[offset++] = port & 0xFF;
                long w = write_uncompressed_name_ext(res, offset, max_res_len, target, false);   /* D17-4 */
                if (w < 0) return -1;
                offset += w;
                break;
            }
            case 19: { // X25
                if (rec->rdata_count < 1) return -1;
                if (write_char_string(res, max_res_len, &offset, rec->rdata[0]) != 0) return -1;
                break;
            }
            case 20: { // ISDN
                if (rec->rdata_count < 1) return -1;
                // ISDN-address
                if (write_char_string(res, max_res_len, &offset, rec->rdata[0]) != 0) return -1;
                // SA (Subaddress, オプション)
                if (rec->rdata_count > 1) {
                    if (write_char_string(res, max_res_len, &offset, rec->rdata[1]) != 0) return -1;
                }
                break;
            }
            case 22: { // NSAP
                if (rec->rdata_count < 1) return -1;
                uint8_t nsap_bin[255];
                // parser側ですでに "0x" と "." は除去されているので、純粋にデコードするだけ
                int dec_len = hex_decode(rec->rdata[0], nsap_bin, sizeof(nsap_bin));
                if (dec_len < 0) return -1;
                if (offset + (size_t)dec_len > max_res_len) return -1;
                memcpy(&res[offset], nsap_bin, (size_t)dec_len);
                offset += (size_t)dec_len;
                break;
            }
            case 27: { // GPOS
                // Longitude, Latitude, Altitude の3つの文字列が必要
                if (rec->rdata_count < 3) return -1;
                for (int i = 0; i < 3; i++) {
                    if (write_char_string(res, max_res_len, &offset, rec->rdata[i]) != 0) return -1;
                }
                break;
            }
            case 29: { // LOC
                if ((size_t)offset + 16 > max_res_len) return -1;

                int idx = 0;
                double lat_sec, lon_sec;
                char lat_dir, lon_dir;
                if (loc_parse_coord(rec->rdata, rec->rdata_count, &idx, &lat_sec, &lat_dir) != 0) return -1;
                if (lat_dir != 'N' && lat_dir != 'S') return -1; // 1つ目は南北のみ許可
                if (loc_parse_coord(rec->rdata, rec->rdata_count, &idx, &lon_sec, &lon_dir) != 0) return -1;
                if (lon_dir != 'E' && lon_dir != 'W') return -1; // 2つ目は東西のみ許可

                // 度分秒の合計が範囲内か(緯度0-90度=0-324000秒、経度0-180度=0-648000秒)
                if (lat_sec < 0 || lat_sec > 324000.0) return -1;
                if (lon_sec < 0 || lon_sec > 648000.0) return -1;

                double alt_m = 0, size_m = 1, hp_m = 10000, vp_m = 10;
                if (idx < rec->rdata_count) alt_m  = parse_double_c(rec->rdata[idx++], NULL);
                if (idx < rec->rdata_count) size_m = parse_double_c(rec->rdata[idx++], NULL);
                if (idx < rec->rdata_count) hp_m   = parse_double_c(rec->rdata[idx++], NULL);
                if (idx < rec->rdata_count) vp_m   = parse_double_c(rec->rdata[idx++], NULL);
                /* review low L4 dns_wire.c [10]: out-of-range values used to wrap into the uint32 / exponent bytes */
                if (!loc_altitude_ok(alt_m) || !loc_precsize_ok(size_m) ||
                    !loc_precsize_ok(hp_m) || !loc_precsize_ok(vp_m)) return -1;

                uint8_t size_b = loc_encode_precsize(size_m);
                uint8_t hp_b   = loc_encode_precsize(hp_m);
                uint8_t vp_b   = loc_encode_precsize(vp_m);

                int64_t lat_signed = (int64_t)llround(lat_sec * 1000.0) * (lat_dir == 'S' ? -1 : 1);
                int64_t lon_signed = (int64_t)llround(lon_sec * 1000.0) * (lon_dir == 'W' ? -1 : 1);
                uint32_t lat_wire = (uint32_t)(0x80000000LL + lat_signed);
                uint32_t lon_wire = (uint32_t)(0x80000000LL + lon_signed);
                uint32_t alt_wire = (uint32_t)(llround(alt_m * 100.0) + 10000000LL);

                res[offset++] = 0; // VERSION
                res[offset++] = size_b;
                res[offset++] = hp_b;
                res[offset++] = vp_b;
                res[offset++] = lat_wire >> 24; res[offset++] = lat_wire >> 16;
                res[offset++] = lat_wire >> 8;  res[offset++] = lat_wire;
                res[offset++] = lon_wire >> 24; res[offset++] = lon_wire >> 16;
                res[offset++] = lon_wire >> 8;  res[offset++] = lon_wire;
                res[offset++] = alt_wire >> 24; res[offset++] = alt_wire >> 16;
                res[offset++] = alt_wire >> 8;  res[offset++] = alt_wire;
                break;
            }
            case 42: { // APL
                for (int i = 0; i < rec->rdata_count; i++) {
                    char item_buf[300];
                    strncpy(item_buf, rec->rdata[i], sizeof(item_buf) - 1);
                    item_buf[sizeof(item_buf) - 1] = '\0';

                    char *p = item_buf;
                    bool negate = false;
                    if (*p == '!') { negate = true; p++; }

                    char *colon = strchr(p, ':');
                    if (!colon) return -1;
                    *colon = '\0';
                    uint16_t afi;
                    if (!parse_u16(p, &afi)) return -1;
                    char *addr_prefix = colon + 1;
                    char *slash = strchr(addr_prefix, '/');
                    if (!slash) return -1;
                    *slash = '\0';
                    uint8_t prefix;
                    if (!parse_u8(slash + 1, &prefix)) return -1;

                    uint8_t addr_bytes[16];
                    int addr_len;
                    if (afi == 1) {
                        struct in_addr a;
                        if (inet_pton(AF_INET, addr_prefix, &a) != 1) return -1;
                        if (prefix > 32) return -1;
                        memcpy(addr_bytes, &a.s_addr, 4);
                        addr_len = 4;
                    } else if (afi == 2) {
                        struct in6_addr a;
                        if (inet_pton(AF_INET6, addr_prefix, &a) != 1) return -1;
                        if (prefix > 128) return -1;
                        memcpy(addr_bytes, &a.s6_addr, 16);
                        addr_len = 16;
                    } else {
                        return -1; // 未対応のAddress Family
                    }

                    // 末尾ゼロバイトを省略
                    int afdlength = addr_len;
                    while (afdlength > 0 && addr_bytes[afdlength - 1] == 0) afdlength--;

                    if (offset + 4 + (size_t)afdlength > max_res_len) return -1;
                    res[offset++] = (afi >> 8) & 0xFF; res[offset++] = afi & 0xFF;
                    res[offset++] = (uint8_t)prefix;
                    res[offset++] = (uint8_t)((negate ? 0x80 : 0) | (afdlength & 0x7F));
                    memcpy(&res[offset], addr_bytes, (size_t)afdlength);
                    offset += afdlength;
                }
                break;
            }
            case 257: { // CAA
                if (rec->rdata_count < 3) return -1;
                uint8_t flags;
                if (!parse_u8(rec->rdata[0], &flags)) return -1;
                size_t tag_len = strlen(rec->rdata[1]);
                if (tag_len == 0 || tag_len > 255) return -1; // RFC 8659: Tagは1-255バイト
                size_t val_len = strlen(rec->rdata[2]);
                if ((size_t)offset + 2 + tag_len + val_len > max_res_len) return -1;
                
                res[offset++] = flags;
                res[offset++] = (uint8_t)tag_len;
                memcpy(&res[offset], rec->rdata[1], tag_len); offset += tag_len;
                memcpy(&res[offset], rec->rdata[2], val_len); offset += val_len;
                break;
            }
            case 6: { // SOA
                if (rec->rdata_count < 7) return -1;
                if (rec->is_cached && rec->cache.soa.mname_wire && rec->cache.soa.rname_wire) {
                    if (!comp_ctx) {
                        if ((size_t)offset + rec->cache.soa.mname_wire_len + rec->cache.soa.rname_wire_len + 20 > max_res_len) return -1;
                        memcpy(&res[offset], rec->cache.soa.mname_wire, rec->cache.soa.mname_wire_len);
                        offset += rec->cache.soa.mname_wire_len;
                        memcpy(&res[offset], rec->cache.soa.rname_wire, rec->cache.soa.rname_wire_len);
                        offset += rec->cache.soa.rname_wire_len;
                    } else {
                        if (compress_name(res, &offset, rec->cache.soa.mname_wire, comp_ctx, max_res_len) != 0 ||
                            compress_name(res, &offset, rec->cache.soa.rname_wire, comp_ctx, max_res_len) != 0) return -1;
                        if ((size_t)offset + 20 > max_res_len) return -1;
                    }
                    memcpy(&res[offset], rec->cache.soa.numbers_wire, 20);
                    offset += 20;
                    break;
                }
                const char *mname;
                const char *rname;
                uint32_t numbers[5];
                if (rec->is_cached) {
                    mname = rec->cache.soa.mname;
                    rname = rec->cache.soa.rname;
                    numbers[0] = rec->cache.soa.serial;
                    numbers[1] = rec->cache.soa.refresh;
                    numbers[2] = rec->cache.soa.retry;
                    numbers[3] = rec->cache.soa.expire;
                    numbers[4] = rec->cache.soa.minimum;
                } else {
                    mname = rec->rdata[0];
                    rname = rec->rdata[1];
                    numbers[0] = strtoul(rec->rdata[2], NULL, 10);
                    for (int j = 1; j < 5; j++) {
                        numbers[j] = parse_ttl_value(rec->rdata[j + 2]);
                    }
                }
                if (write_dns_name_str(res, &offset, mname, comp_ctx, max_res_len) != 0 ||
                    write_dns_name_str(res, &offset, rname, comp_ctx, max_res_len) != 0) return -1;
                if ((size_t)offset + 20 > max_res_len) return -1;
                for (int j = 0; j < 5; j++) {
                    uint32_t val = numbers[j];
                    res[offset++] = val >> 24; res[offset++] = (val >> 16) & 0xFF; res[offset++] = (val >> 8) & 0xFF; res[offset++] = val & 0xFF;
                }
                break;
            }
            case 56: // NINFO — wire format identical to TXT
            case 261: case 262: // RESINFO (RFC 9606 section 4), WALLET: one or more <character-string>s, as TXT
            case 16: case 99: case 258: { // TXT, SPF, AVC
                if (rec->is_cached && rec->cache.txt.wire_data) {
                    if ((size_t)offset + rec->cache.txt.wire_len > max_res_len) return -1;
                    memcpy(&res[offset], rec->cache.txt.wire_data, rec->cache.txt.wire_len);
                    offset += rec->cache.txt.wire_len;
                    break;
                }
                if (rec->rdata_count == 0) return -1;
                size_t required = 0;
                for (int j = 0; j < rec->rdata_count; j++) {
                    size_t len = strlen(rec->rdata[j]);
                    size_t chunks = (len + 254) / 255;
                    if (chunks == 0) chunks = 1;
                    required += chunks + len;
                }
                if ((size_t)offset + required > max_res_len) return -1;
                
                for (int j = 0; j < rec->rdata_count; j++) {
                    size_t len = strlen(rec->rdata[j]);
                    const char *str = rec->rdata[j];
                    if (len == 0) {
                        res[offset++] = 0;
                    } else {
                        while (len > 0) {
                            size_t chunk_len = (len > 255) ? 255 : len;
                            res[offset++] = chunk_len;
                            memcpy(&res[offset], str, chunk_len);
                            offset += chunk_len;
                            str += chunk_len;
                            len -= chunk_len;
                        }
                    }
                }
                break;
            }
            case 45: { // IPSECKEY
                if (rec->rdata_count < 3) return -1;
                uint8_t prec, gw_type, alg;
                if (!parse_u8(rec->rdata[0], &prec) ||
                    !parse_u8(rec->rdata[1], &gw_type) ||
                    !parse_u8(rec->rdata[2], &alg)) return -1;
                if ((size_t)offset + 3 > max_res_len) return -1;
                res[offset++] = prec; res[offset++] = gw_type; res[offset++] = alg;
                
                /* RFC 4025 §3.1: gateway 欄は必須 (type 0 なら "."), 公開鍵は省略できる (長さ 0) */
                if (rec->rdata_count < 4) return -1;
                int pk_idx = 4;
                if (gw_type == 0) { // no gateway
                    if (strcmp(rec->rdata[3], ".") != 0) return -1;
                } else if (gw_type == 1) { // IPv4
                    if ((size_t)offset + 4 > max_res_len) return -1;
                    struct in_addr addr;
                    if (inet_pton(AF_INET, rec->rdata[3], &addr) != 1) return -1;
                    memcpy(&res[offset], &addr.s_addr, 4); offset += 4;
                } else if (gw_type == 2) { // IPv6
                    if ((size_t)offset + 16 > max_res_len) return -1;
                    struct in6_addr addr;
                    if (inet_pton(AF_INET6, rec->rdata[3], &addr) != 1) return -1;
                    memcpy(&res[offset], &addr.s6_addr, 16); offset += 16;
                } else if (gw_type == 3) { // Domain name
                    /* X-37: IPSECKEY は RFC 4034 §6.2 item 3 の一覧に無いので、名前の大文字小文字を保つ
                     * (署名者はそのまま署名する。小文字にすると RRSIG が検証できない) */
                    long w = write_uncompressed_name_ext(res, offset, max_res_len, rec->rdata[3], false);
                    if (w < 0) return -1;
                    offset += (size_t)w;
                } else {
                    return -1;
                }
                
                if (pk_idx < rec->rdata_count) {
                    size_t off = offset;
                    if (decode_concat_b64_rdata(&rec->rdata[pk_idx], rec->rdata_count - pk_idx, res, max_res_len, &off) != 0) return -1;
                    offset = off;
                }
                break;
            }
            case 260: { // AMTRELAY
                if (rec->rdata_count < 3) return -1;
                uint8_t prec, dbit, type;
                if (!parse_u8(rec->rdata[0], &prec) ||
                    !parse_u8(rec->rdata[1], &dbit) ||
                    !parse_u8(rec->rdata[2], &type)) return -1;
                if (dbit > 1) return -1;
                if ((size_t)offset + 2 > max_res_len) return -1;
                res[offset++] = prec;
                res[offset++] = (dbit << 7) | (type & 0x7F);
                
                if (type == 1) { // IPv4
                    if (rec->rdata_count < 4) return -1;
                    if ((size_t)offset + 4 > max_res_len) return -1;
                    struct in_addr addr;
                    if (inet_pton(AF_INET, rec->rdata[3], &addr) != 1) return -1;
                    memcpy(&res[offset], &addr.s_addr, 4); offset += 4;
                } else if (type == 2) { // IPv6
                    if (rec->rdata_count < 4) return -1;
                    if ((size_t)offset + 16 > max_res_len) return -1;
                    struct in6_addr addr;
                    if (inet_pton(AF_INET6, rec->rdata[3], &addr) != 1) return -1;
                    memcpy(&res[offset], &addr.s6_addr, 16); offset += 16;
                } else if (type == 3) { // Domain name
                    if (rec->rdata_count < 4) return -1;
                    /* X-37: AMTRELAY は RFC 4034 §6.2 item 3 の一覧に無い: 大文字小文字を保つ */
                    long w = write_uncompressed_name_ext(res, offset, max_res_len, rec->rdata[3], false);
                    if (w < 0) return -1;
                    offset += (size_t)w;
                } else if (type != 0) {
                    return -1;
                }
                break;
            }
            case 104: { // NID
                if (rec->rdata_count < 2) return -1;
                if ((size_t)offset + 10 > max_res_len) return -1;
                uint16_t pref;
                if (!parse_u16(rec->rdata[0], &pref)) return -1;
                res[offset++] = pref >> 8; res[offset++] = pref & 0xFF;
                uint8_t nodeid[8];
                if (!parse_nid_identifier(rec->rdata[1], nodeid)) return -1;
                memcpy(&res[offset], nodeid, 8); offset += 8;
                break;
            }
            case 105: { // L32
                if (rec->rdata_count < 2) return -1;
                if ((size_t)offset + 6 > max_res_len) return -1;
                uint16_t pref;
                if (!parse_u16(rec->rdata[0], &pref)) return -1;
                res[offset++] = pref >> 8; res[offset++] = pref & 0xFF;
                struct in_addr addr;
                if (inet_pton(AF_INET, rec->rdata[1], &addr) != 1) return -1;
                memcpy(&res[offset], &addr.s_addr, 4); offset += 4;
                break;
            }
            case 106: { // L64
                if (rec->rdata_count < 2) return -1;
                if ((size_t)offset + 10 > max_res_len) return -1;
                uint16_t pref;
                if (!parse_u16(rec->rdata[0], &pref)) return -1;
                res[offset++] = pref >> 8; res[offset++] = pref & 0xFF;
                uint8_t loc64[8];
                if (!parse_nid_identifier(rec->rdata[1], loc64)) return -1;
                memcpy(&res[offset], loc64, 8); offset += 8;
                break;
            }
            case 44: { // SSHFP
                /* the fingerprint may be empty ("1 0": BIND takes it for fingerprint type 0 and the types it does not know, the
                 * structure check refuses it for SHA-1 / SHA-256, RFC 4255 3.1.3, RFC 6594 5); the zone-file writer writes no token for it */
                if (rec->rdata_count < 2) return -1;
                uint8_t alg, fptype;
                if (!parse_u8(rec->rdata[0], &alg) ||
                    !parse_u8(rec->rdata[1], &fptype)) return -1;
                if ((size_t)offset + 2 > max_res_len) return -1;
                res[offset++] = alg;
                res[offset++] = fptype;
                size_t off = offset;
                if (decode_concat_hex_rdata(&rec->rdata[2], rec->rdata_count - 2, res, max_res_len, &off) != 0) return -1;
                offset = off;
                break;
            }
            case 24: // SIG (RFC 2535) — wire format identical to RRSIG (RFC 4034)
            case 46: { // RRSIG
                if (rec->rdata_count < 9) return -1;
                uint16_t type_covered;
                uint8_t algorithm;
                uint8_t labels;
                uint32_t orig_ttl;
                uint32_t sig_exp;
                uint32_t sig_inc;
                uint16_t key_tag;
                const char *signer;
                if (rec->is_cached) {
                    type_covered = rec->cache.rrsig.type_covered;
                    algorithm = rec->cache.rrsig.algorithm;
                    labels = rec->cache.rrsig.labels;
                    orig_ttl = rec->cache.rrsig.orig_ttl;
                    sig_exp = rec->cache.rrsig.sig_exp;
                    sig_inc = rec->cache.rrsig.sig_inc;
                    key_tag = rec->cache.rrsig.key_tag;
                    signer = rec->cache.rrsig.signer;
                } else {
                    type_covered = get_type_code(rec->rdata[0]);
                    if (!dns_secalg_from_text(rec->rdata[1], &algorithm) ||
                        !parse_u8(rec->rdata[2], &labels)) return -1;
                    /* the Original TTL is a decimal number (RFC 4034 3.2; BIND: no unit, "1h" and "abc" refused, where strtoul gave 1 and 0) */
                    if (!parse_u32(rec->rdata[3], &orig_ttl)) return -1;
                    if (!dns_dnssec_time_from_text(rec->rdata[4], &sig_exp) ||
                        !dns_dnssec_time_from_text(rec->rdata[5], &sig_inc)) return -1;
                    if (!parse_u16(rec->rdata[6], &key_tag)) return -1;
                    signer = rec->rdata[7];
                }

                if ((size_t)offset + 18 > max_res_len) return -1;
                res[offset++] = type_covered >> 8; res[offset++] = type_covered & 0xFF;
                res[offset++] = algorithm;
                res[offset++] = labels;
                res[offset++] = orig_ttl >> 24; res[offset++] = (orig_ttl >> 16) & 0xFF;
                res[offset++] = (orig_ttl >> 8) & 0xFF; res[offset++] = orig_ttl & 0xFF;
                res[offset++] = sig_exp >> 24; res[offset++] = (sig_exp >> 16) & 0xFF;
                res[offset++] = (sig_exp >> 8) & 0xFF; res[offset++] = sig_exp & 0xFF;
                res[offset++] = sig_inc >> 24; res[offset++] = (sig_inc >> 16) & 0xFF;
                res[offset++] = (sig_inc >> 8) & 0xFF; res[offset++] = sig_inc & 0xFF;
                res[offset++] = key_tag >> 8; res[offset++] = key_tag & 0xFF;

                long w = write_uncompressed_name_ext(res, offset, max_res_len, signer, false);   /* D17-4 */
                if (w < 0) return -1;
                offset += w;

                if (rec->is_cached && rec->cache.rrsig.signature) {
                    if ((size_t)offset + rec->cache.rrsig.signature_len > max_res_len) return -1;
                    memcpy(&res[offset], rec->cache.rrsig.signature, rec->cache.rrsig.signature_len);
                    offset += rec->cache.rrsig.signature_len;
                } else {
                    size_t off = offset;
                    if (decode_concat_b64_rdata(&rec->rdata[8], rec->rdata_count - 8, res, max_res_len, &off) != 0) return -1;
                    offset = off;
                }
                break;
            }
            case 47: { // NSEC
                if (rec->rdata_count < 2) return -1;
                long w = write_uncompressed_name_ext(res, offset, max_res_len, rec->rdata[0], false);
                if (w < 0) return -1;
                offset += w;
                if (encode_type_bitmap(res, max_res_len, &offset, &rec->rdata[1], rec->rdata_count - 1) != 0) return -1;
                break;
            }
            case 50: { // NSEC3
                /* RFC 5155 3.2.1: the Type Bit Maps field may be empty (that is exactly what an NSEC3 for an
                 * Empty Non-Terminal looks like), so only the five fixed fields are mandatory. */
                if (rec->rdata_count < 5) return -1;
                uint8_t halg, flags;
                uint16_t iterations;
                if (!parse_u8(rec->rdata[0], &halg) ||
                    !parse_u8(rec->rdata[1], &flags) ||
                    !parse_u16(rec->rdata[2], &iterations)) return -1;
                uint8_t salt[255];
                size_t salt_len = 0;
                if (strcmp(rec->rdata[3], "-") != 0) {
                    salt_len = hex_token_strict(rec->rdata[3], salt, sizeof(salt));
                    if (salt_len == (size_t)-1) return -1;
                }
                uint8_t next_hash[255];
                size_t next_hash_len = base32hex_decode(rec->rdata[4], next_hash, sizeof(next_hash));
                /* RFC 5155 3.1.6: the Hash Length is 1 to 255 octets.  A field that decodes to no octet ("0", one digit
                 * is fewer than 8 bits) was encoded with Hash Length 0, which the wire decoder above and
                 * zone_image_validate_ex() refuse: a database zone with such a row failed at its encoding (fuzz_pdns_content) */
                if (next_hash_len == (size_t)-1 || next_hash_len == 0) return -1;

                if ((size_t)offset + 5 + salt_len + 1 + next_hash_len > max_res_len) return -1;
                res[offset++] = halg;
                res[offset++] = flags;
                res[offset++] = iterations >> 8; res[offset++] = iterations & 0xFF;
                res[offset++] = (uint8_t)salt_len;
                memcpy(&res[offset], salt, salt_len); offset += salt_len;
                res[offset++] = (uint8_t)next_hash_len;
                memcpy(&res[offset], next_hash, next_hash_len); offset += next_hash_len;

                if (encode_type_bitmap(res, max_res_len, &offset, &rec->rdata[5], rec->rdata_count - 5) != 0) return -1;
                break;
            }
            case 52: case 53: { // TLSA / SMIMEA
                if (rec->rdata_count < 4) return -1;
                uint8_t usage, selector, matching;
                if (!parse_u8(rec->rdata[0], &usage) ||
                    !parse_u8(rec->rdata[1], &selector) ||
                    !parse_u8(rec->rdata[2], &matching)) return -1;
                if ((size_t)offset + 3 > max_res_len) return -1;
                res[offset++] = usage;
                res[offset++] = selector;
                res[offset++] = matching;
                size_t off = offset;
                if (decode_concat_hex_rdata(&rec->rdata[3], rec->rdata_count - 3, res, max_res_len, &off) != 0) return -1;
                offset = off;
                break;
            }
            case 37: { // CERT
                if (rec->rdata_count < 4) return -1;
                uint16_t cert_type, key_tag;
                uint8_t algorithm;
                if (!dns_cert_type_from_text(rec->rdata[0], &cert_type) ||   /* RFC 4398 2.2: a number or a mnemonic */
                    !parse_u16(rec->rdata[1], &key_tag) ||
                    !dns_secalg_from_text(rec->rdata[2], &algorithm)) return -1;
                if ((size_t)offset + 5 > max_res_len) return -1;
                res[offset++] = cert_type >> 8; res[offset++] = cert_type & 0xFF;
                res[offset++] = key_tag >> 8; res[offset++] = key_tag & 0xFF;
                res[offset++] = algorithm;
                size_t off = offset;
                if (decode_concat_b64_rdata(&rec->rdata[3], rec->rdata_count - 3, res, max_res_len, &off) != 0) return -1;
                offset = off;
                break;
            }
            case 35: { // NAPTR
                if (rec->rdata_count < 6) return -1;
                if ((size_t)offset + 4 > max_res_len) return -1;
                uint16_t order, pref;
                if (!parse_u16(rec->rdata[0], &order) ||
                    !parse_u16(rec->rdata[1], &pref)) return -1;
                res[offset++] = order >> 8; res[offset++] = order & 0xFF;
                res[offset++] = pref >> 8;  res[offset++] = pref & 0xFF;
                const char *cstrs[3] = { rec->rdata[2], rec->rdata[3], rec->rdata[4] };
                for (int k = 0; k < 3; k++) {
                    if (write_char_string(res, max_res_len, &offset, cstrs[k]) != 0) return -1;
                }
                long w = write_uncompressed_name_ext(res, offset, max_res_len, rec->rdata[5], false);   /* D17-4 */
                if (w < 0) return -1;
                offset += (size_t)w;
                break;
            }
            case 51: { // NSEC3PARAM
                if (rec->rdata_count < 4) return -1;
                uint8_t halg, flags;
                uint16_t iterations;
                if (!parse_u8(rec->rdata[0], &halg) ||
                    !parse_u8(rec->rdata[1], &flags) ||
                    !parse_u16(rec->rdata[2], &iterations)) return -1;
                uint8_t salt[255];
                size_t salt_len = 0;
                if (strcmp(rec->rdata[3], "-") != 0) {
                    salt_len = hex_token_strict(rec->rdata[3], salt, sizeof(salt));
                    if (salt_len == (size_t)-1) return -1;
                }
                if ((size_t)offset + 5 + salt_len > max_res_len) return -1;
                res[offset++] = halg;
                res[offset++] = flags;
                res[offset++] = iterations >> 8; res[offset++] = iterations & 0xFF;
                res[offset++] = (uint8_t)salt_len;
                memcpy(&res[offset], salt, salt_len); offset += salt_len;
                break;
            }
            case 55: { // HIP
                if (rec->rdata_count < 3) return -1;
                uint8_t pk_alg;
                if (!parse_u8(rec->rdata[0], &pk_alg)) return -1;
                uint8_t hit[255];
                size_t hit_len = hex_token_strict(rec->rdata[1], hit, sizeof(hit));
                if (hit_len == (size_t)-1) return -1;
                
                /* RFC 8005 s5: the public key is one base64 token (BIND hip_55.c reads one token), the Rendezvous Servers are the
                 * tokens after it - dotted or not, a relative name is made absolute by the zone parser (review low L4, D17) */
                const char *pk_b64 = rec->rdata[2];
                size_t pk_b64_len = strlen(pk_b64);
                int r_idx = 3;

                // pk_b64 must be a well-formed base64 quantum (non-empty, multiple of 4)
                // or EVP_DecodeBlock's returned length can be smaller than the padding
                // count below, underflowing pk_len (uint16_t) into a huge value.
                if (pk_b64_len == 0 || (pk_b64_len % 4) != 0) return -1;

                if ((size_t)offset + 4 + hit_len > max_res_len) return -1;
                
                res[offset++] = (uint8_t)hit_len;
                res[offset++] = pk_alg;
                
                int pk_len_offset = offset;
                offset += 2;
                
                memcpy(&res[offset], hit, hit_len);
                offset += hit_len;
                
                size_t pk_end = offset;
                if (decode_b64_buffer(pk_b64, pk_b64_len, res, max_res_len, &pk_end) != 0) return -1;
                if (pk_end - offset > 0xFFFF) return -1; // the public key length is 16 bits
                uint16_t pk_len = (uint16_t)(pk_end - offset);
                res[pk_len_offset] = pk_len >> 8;
                res[pk_len_offset + 1] = pk_len & 0xFF;
                offset += pk_len;
                
                // 残りのトークンを Rendezvous Server (非圧縮ドメイン名) として書き出す
                // X-37: HIP は RFC 4034 §6.2 item 3 の一覧に無い (RFC 8005 §5): 大文字小文字を保つ
                for (; r_idx < rec->rdata_count; r_idx++) {
                    long w = write_uncompressed_name_ext(res, offset, max_res_len, rec->rdata[r_idx], false);
                    if (w < 0) return -1;
                    offset += w;
                }
                break;
            }            case 64: case 65: { // HTTPS / SVCB (RFC 9460)
                if (rec->rdata_count < 2) return -1;
                if ((size_t)offset + 2 > max_res_len) return -1;
                uint16_t svc_prio;
                if (!parse_u16(rec->rdata[0], &svc_prio)) return -1;
                res[offset++] = svc_prio >> 8; res[offset++] = svc_prio & 0xFF;
                long w = write_uncompressed_name_ext(res, offset, max_res_len, rec->rdata[1], false);
                if (w < 0) return -1;
                offset += w;
                
                // SvcParamsの収集 & ソート (RFC 9460 §2.1, §2.2, §8)
                typedef struct {
                    uint16_t key;
                    uint16_t val_offset;
                    uint16_t val_len;
                } svcparam_entry_t;

                svcparam_entry_t params[64];
                uint8_t val_storage[8192];
                int param_count = 0;
                uint16_t storage_offset = 0;
                uint16_t mandatory_refs[64];
                size_t mandatory_ref_count = 0;
                bool has_mandatory_param = false;

                for (int i = 2; i < rec->rdata_count; i++) {
                    /* the SvcParam in the canonical text form the zone parser keeps (dns_svcparam_canon()): the key, or key=value
                     * with the value bare or quoted; the value is char-string decoded here (RFC 9460 2.1, Appendix A) */
                    const char *param = rec->rdata[i];
                    const char *eq = strchr(param, '=');
                    size_t klen = eq ? (size_t)(eq - param) : strlen(param);
                    bool raw_key = false;
                    long key = svc_key_from_name(param, klen, false, &raw_key);
                    if (key < 0) return -1;   /* RFC 9460 s2.1: a registered name or keyNNNNN; review low L4 dns_wire.c [11] */
                    /* key65535 (RFC 9460 14.3.2: reserved, "Invalid key") is taken as BIND 9.20 svc_keyfromregion() takes it (a key 0-65535) */
                    if (param_count >= 64) return -1;
                    // RFC 9460 §2.1: keys MUST NOT be repeated
                    for (int j = 0; j < param_count; j++) {
                        if (params[j].key == key) return -1;
                    }
                    uint8_t val[4096];
                    size_t vlen = 0;
                    if (eq && svc_value_octets(eq + 1, val, sizeof(val), &vlen) != 0) return -1;

                    uint8_t val_wire[4096];
                    size_t val_len = 0;
                    if (raw_key) {
                        /* RFC 9460 s2.1: "keyNNNNN" (also of a key with a name: key3=ab is port 24930, as in BIND): "the decoded value
                         * SHALL be used as its wire-format encoding"; svcb_params_check() then checks it as the key's value */
                        memcpy(val_wire, val, vlen);
                        val_len = vlen;
                    } else if (key == 0 || key == 4 || key == 6) {
                        /* mandatory (s8), ipv4hint / ipv6hint (s7.3): a comma-separated list of simple items (Appendix A.1: no empty
                         * item; the value has no escape, dns_svcparam_canon() refuses one) */
                        char item[64];
                        size_t pos = 0;
                        do {
                            if (svc_simple_item(val, vlen, &pos, item, sizeof(item)) != 0) return -1;
                            if (key == 0) {
                                bool r;
                                long mkey = svc_key_from_name(item, strlen(item), true, &r);   /* (BIND takes mandatory=ALPN) */
                                if (mkey <= 0) return -1;   /* RFC 9460 s8: not "mandatory" itself (key65535: as BIND) */
                                if (val_len >= 2 * 64) return -1;   /* (mandatory_refs[64]; there are at most 64 SvcParams) */
                                for (size_t m = 0; m < val_len; m += 2)
                                    if (((val_wire[m] << 8) | val_wire[m + 1]) == mkey) return -1;   /* s8: a key only once */
                                val_wire[val_len++] = (uint8_t)(mkey >> 8);
                                val_wire[val_len++] = (uint8_t)(mkey & 0xFF);
                            } else {
                                size_t al = key == 4 ? 4 : 16;
                                if (val_len + al > sizeof(val_wire)) return -1;
                                if (inet_pton(key == 4 ? AF_INET : AF_INET6, item, &val_wire[val_len]) != 1) return -1;
                                val_len += al;
                            }
                        } while (pos < vlen);
                        if (key == 0) {
                            /* RFC 9460 §8: mandatory値リストも昇順ソート; the keys listed are checked against the RR below */
                            size_t mkey_count = val_len / 2;
                            for (size_t a = 0; a < mkey_count; a++)
                                mandatory_refs[a] = (uint16_t)((val_wire[2 * a] << 8) | val_wire[2 * a + 1]);
                            for (size_t a = 0; a + 1 < mkey_count; a++)
                                for (size_t b = a + 1; b < mkey_count; b++)
                                    if (mandatory_refs[b] < mandatory_refs[a]) {
                                        uint16_t tmp = mandatory_refs[a];
                                        mandatory_refs[a] = mandatory_refs[b];
                                        mandatory_refs[b] = tmp;
                                    }
                            for (size_t a = 0; a < mkey_count; a++) {
                                val_wire[2 * a] = (uint8_t)(mandatory_refs[a] >> 8);
                                val_wire[2 * a + 1] = (uint8_t)(mandatory_refs[a] & 0xFF);
                            }
                            has_mandatory_param = true;
                            mandatory_ref_count = mkey_count;
                        }
                    } else if (key == 1) {
                        /* alpn (s7.1.1): a comma-separated list (Appendix A.1) of alpn-ids of 1-255 octets, decoded after the
                         * char-string decoding: "\," is a comma and "\\" a backslash inside an alpn-id (Figure 10: alpn="f\\\\oo\\,bar,h2"
                         * is f\oo,bar and h2).  BIND 9.20 also takes "\" before any other octet as that octet; so here */
                        size_t pos = 0;
                        do {
                            size_t lenpos = val_len++, l = 0;
                            if (lenpos >= sizeof(val_wire)) return -1;
                            while (pos < vlen && val[pos] != ',') {
                                uint8_t c = val[pos++];
                                if (c == '\\') {
                                    if (pos >= vlen) return -1;   /* a "\" at the end escapes nothing */
                                    c = val[pos++];
                                }
                                if (l >= 255 || val_len >= sizeof(val_wire)) return -1;
                                val_wire[val_len++] = c;
                                l++;
                            }
                            if (l == 0) return -1;   /* an empty alpn-id: "", "a,,b", "a," (BIND: syntax error) */
                            val_wire[lenpos] = (uint8_t)l;
                            if (pos < vlen) {
                                pos++;   /* the ',' */
                                if (pos == vlen) return -1;
                            }
                        } while (pos < vlen);
                    } else if (key == 3) {
                        /* port (s7.2): a decimal number 0-65535 */
                        char num[8];
                        uint16_t p;
                        if (vlen == 0 || vlen >= sizeof(num) || memchr(val, '\0', vlen)) return -1;
                        memcpy(num, val, vlen);
                        num[vlen] = '\0';
                        if (!parse_u16(num, &p)) return -1;
                        val_wire[val_len++] = (uint8_t)(p >> 8);
                        val_wire[val_len++] = (uint8_t)(p & 0xFF);
                    } else if (key == 5) {
                        /* ech: base64 (RFC 4648), an empty value taken, as BIND 9.20 does; the blanks BIND skips inside (space, tab, CR) are
                         * not in the canonical text (dns_svcparam_canon()) */
                        if (vlen > 0 && decode_b64_buffer((const char *)val, vlen, val_wire, sizeof(val_wire), &val_len) != 0) return -1;
                    } else {
                        /* no-default-alpn: no value (s7.1.1; svcb_params_check() refuses one) */
                        memcpy(val_wire, val, vlen);
                        val_len = vlen;
                    }

                    if ((size_t)(storage_offset + val_len) > sizeof(val_storage)) return -1;
                    params[param_count].key = key;
                    params[param_count].val_offset = storage_offset;
                    params[param_count].val_len = val_len;
                    if (val_len > 0) {
                        memcpy(&val_storage[storage_offset], val_wire, val_len);
                        storage_offset += val_len;
                    }
                    param_count++;
                }

                // RFC 9460 §8: mandatoryの値リストに列挙されたキーは、
                // 同じレコードのSvcParamsに実際に存在しなければならない
                if (has_mandatory_param) {
                    for (size_t m = 0; m < mandatory_ref_count; m++) {
                        bool found = false;
                        for (int p = 0; p < param_count; p++) {
                            if (params[p].key == mandatory_refs[m]) { found = true; break; }
                        }
                        if (!found) return -1; // self-consistency違反
                    }
                }

                // RFC 9460 §2.2: SvcParamKeys SHALL appear in increasing numeric order
                for (int a = 0; a < param_count - 1; a++) {
                    for (int b = a + 1; b < param_count; b++) {
                        if (params[b].key < params[a].key) {
                            svcparam_entry_t tmp = params[a];
                            params[a] = params[b];
                            params[b] = tmp;
                        }
                    }
                }

                for (int i = 0; i < param_count; i++) {
                    if ((size_t)offset + 4 + params[i].val_len > max_res_len) return -1;
                    res[offset++] = params[i].key >> 8; res[offset++] = params[i].key & 0xFF;
                    res[offset++] = params[i].val_len >> 8; res[offset++] = params[i].val_len & 0xFF;
                    if (params[i].val_len > 0) {
                        memcpy(&res[offset], &val_storage[params[i].val_offset], params[i].val_len);
                        offset += params[i].val_len;
                    }
                }
                break;
            }

            case 66: { // DSYNC (RFC 9859)
                if (rec->rdata_count < 4) return -1;
                uint16_t notify_rrtype;   /* a mnemonic, TYPEnnn or a decimal number 0-65535, as BIND 9.20 fromtext_dsync() */
                if (!dns_rrtype_from_text(rec->rdata[0], &notify_rrtype)) return -1;

                uint8_t scheme;
                if (strcasecmp(rec->rdata[1], "NOTIFY") == 0) {
                    scheme = 1;
                } else {
                    if (!parse_u8(rec->rdata[1], &scheme)) return -1;
                }

                uint16_t port;
                if (!parse_u16(rec->rdata[2], &port)) return -1;

                if ((size_t)offset + 5 > max_res_len) return -1;
                res[offset++] = notify_rrtype >> 8; res[offset++] = notify_rrtype & 0xFF;
                res[offset++] = scheme;
                res[offset++] = port >> 8; res[offset++] = port & 0xFF;

                /* X-37: DSYNC は RFC 4034 §6.2 item 3 の一覧に無い: 大文字小文字を保つ */
                long w = write_uncompressed_name_ext(res, offset, max_res_len, rec->rdata[3], false);
                if (w < 0) return -1;
                offset += w;
                break;
            }
            case 13: { // HINFO
                if (rec->rdata_count < 2) return -1;
                if (write_char_string(res, max_res_len, &offset, rec->rdata[0]) != 0) return -1;
                if (write_char_string(res, max_res_len, &offset, rec->rdata[1]) != 0) return -1;
                break;
            }
            case 256: { // URI
                if (rec->rdata_count < 3) return -1;
                uint16_t prio, weight;
                if (!parse_u16(rec->rdata[0], &prio) ||
                    !parse_u16(rec->rdata[1], &weight)) return -1;
                const char *target = rec->rdata[2];
                size_t tlen = strlen(target);
                if ((size_t)offset + 4 + tlen > max_res_len) return -1;
                res[offset++] = prio >> 8; res[offset++] = prio & 0xFF;
                res[offset++] = weight >> 8; res[offset++] = weight & 0xFF;
                memcpy(&res[offset], target, tlen);
                offset += tlen;
                break;
            }
            case 40: { // SINK (draft-ietf-dnsind-kitchen-sink-02 §2, §3): meaning, coding, subcoding + base64 data
                if (rec->rdata_count < 3) return -1;
                uint8_t meaning, coding, subcoding;
                if (!parse_u8(rec->rdata[0], &meaning) ||
                    !parse_u8(rec->rdata[1], &coding) ||
                    !parse_u8(rec->rdata[2], &subcoding)) return -1;
                if ((size_t)offset + 3 > max_res_len) return -1;
                res[offset++] = meaning; res[offset++] = coding; res[offset++] = subcoding;
                if (rec->rdata_count > 3) {
                    size_t off = offset;
                    if (decode_concat_b64_rdata(&rec->rdata[3], rec->rdata_count - 3, res, max_res_len, &off) != 0) return -1;
                    offset = off;
                }
                break;
            }
            case 61: case 49: { // OPENPGPKEY, DHCID
                if (rec->rdata_count < 1) return -1;
                size_t off = offset;
                if (decode_concat_b64_rdata(rec->rdata, rec->rdata_count, res, max_res_len, &off) != 0) return -1;
                offset = off;
                break;
            }
            case 108: case 109: { // EUI48, EUI64
                if (rec->rdata_count < 1) return -1;
                size_t expected = (rec_type == 108) ? 6 : 8;
                if ((size_t)offset + expected > max_res_len) return -1;
                /* xx-xx-xx-xx-xx-xx (RFC 7043 3.2, 4.2), two hex digits each, as BIND 9.20 fromtext_eui48() / fromtext_eui64() ("bad EUI": no
                 * other separator, no missing leading zero) */
                const char *et = rec->rdata[0];
                if (strlen(et) != expected * 3 - 1) return -1;
                for (size_t k = 0; k < expected * 3 - 1; k++)
                    if (k % 3 == 2 ? et[k] != '-' : !isxdigit((unsigned char)et[k])) return -1;
                uint8_t eui[16];
                size_t dec_len = hex_decode(rec->rdata[0], eui, sizeof(eui));
                if (dec_len != expected) return -1;
                memcpy(&res[offset], eui, expected);
                offset += expected;
                break;
            }
            case 63: { // ZONEMD
                if (rec->rdata_count < 4) return -1;
                uint32_t serial;
                if (!parse_u32(rec->rdata[0], &serial)) return -1;   /* RFC 8976 2.3: a decimal number */
                uint8_t scheme, halg;
                if (!parse_u8(rec->rdata[1], &scheme) ||
                    !parse_u8(rec->rdata[2], &halg)) return -1;
                if ((size_t)offset + 6 > max_res_len) return -1;
                res[offset++] = serial >> 24; res[offset++] = (serial >> 16) & 0xFF;
                res[offset++] = (serial >> 8) & 0xFF; res[offset++] = serial & 0xFF;
                res[offset++] = scheme;
                res[offset++] = halg;
                size_t off = offset;
                if (decode_concat_hex_rdata(&rec->rdata[3], rec->rdata_count - 3, res, max_res_len, &off) != 0) return -1;
                offset = off;
                break;
            }

            case 11: { // WKS
                if (rec->rdata_count < 2) return -1;
                if ((size_t)offset + 5 > max_res_len) return -1;
                struct in_addr addr;
                if (inet_pton(AF_INET, rec->rdata[0], &addr) != 1) return -1;
                memcpy(&res[offset], &addr.s_addr, 4); offset += 4;
                
                // Protocol
                uint8_t proto = 0;
                if (!dns_wks_protocol_from_text(rec->rdata[1], &proto)) return -1;
                res[offset++] = proto;
                
                // Port Bitmap
                uint8_t bitmap[8192] = {0}; // Max port 65535 / 8 = 8192 bytes
                int max_port = -1;
                for (int i = 2; i < rec->rdata_count; i++) {
                    uint16_t port;
                    /* X-38: 読めないポートは黙って落とさず、レコード全体を書けないものにする (ロード時に警告して除く) */
                    if (!dns_wks_port_from_text(rec->rdata[i], proto, &port)) return -1;
                    bitmap[port / 8] |= (1 << (7 - (port % 8)));
                    if ((int)port > max_port) max_port = (int)port;
                }
                if (max_port >= 0) {
                    size_t map_len = (max_port / 8) + 1;
                    if (offset + map_len > max_res_len) return -1;
                    memcpy(&res[offset], bitmap, map_len);
                    offset += map_len;
                }
                break;
            }

            case 14: { // MINFO
                if (rec->rdata_count < 2) return -1;
                if (write_dns_name_str(res, &offset, rec->rdata[0], comp_ctx, max_res_len) != 0 || offset > max_res_len) return -1;
                if (write_dns_name_str(res, &offset, rec->rdata[1], comp_ctx, max_res_len) != 0 || offset > max_res_len) return -1;
                break;
            }
            case 17: { // RP
                if (rec->rdata_count < 2) return -1;
                long w1 = write_uncompressed_name_ext(res, offset, max_res_len, rec->rdata[0], false);   /* D17-4 */
                if (w1 < 0) return -1;
                offset += w1;
                long w2 = write_uncompressed_name_ext(res, offset, max_res_len, rec->rdata[1], false);
                if (w2 < 0) return -1;
                offset += w2;
                break;
            }
            case 18: case 21: case 36: case 107: { // AFSDB, RT, KX, LP
                if (rec->rdata_count < 2) return -1;
                if ((size_t)offset + 2 > max_res_len) return -1;
                uint16_t pref;
                if (!parse_u16(rec->rdata[0], &pref)) return -1;
                res[offset++] = pref >> 8; res[offset++] = pref & 0xFF;
                /* D17-4: the case as written for all four (RFC 4343 s2-s4); AFSDB, RT and KX are lower-cased only in the
                 * canonical form (RFC 4034 s6.2 item 3, dns_canonical_downcase_rdata()); LP (RFC 6742) never */
                long w = write_uncompressed_name_ext(res, offset, max_res_len, rec->rdata[1], false);
                if (w < 0) return -1;
                offset += w;
                break;
            }
            case 26: { // PX
                if (rec->rdata_count < 3) return -1;
                if ((size_t)offset + 2 > max_res_len) return -1;
                uint16_t pref;
                if (!parse_u16(rec->rdata[0], &pref)) return -1;
                res[offset++] = pref >> 8; res[offset++] = pref & 0xFF;
                long w1 = write_uncompressed_name_ext(res, offset, max_res_len, rec->rdata[1], false);   /* D17-4 */
                if (w1 < 0) return -1;
                offset += w1;
                long w2 = write_uncompressed_name_ext(res, offset, max_res_len, rec->rdata[2], false);
                if (w2 < 0) return -1;
                offset += w2;
                break;
            }
            case 62: { // CSYNC
                if (rec->rdata_count < 2) return -1;   /* Serial, Flags, the types: RFC 7477 2.1.1 lets the bit map be empty (no type; BIND 9.20 reads "CSYNC 1 0") */
                uint32_t serial;
                if (!parse_u32(rec->rdata[0], &serial)) return -1;   /* RFC 7477 2.1.1: a decimal number */
                uint16_t flags;
                if (!parse_u16(rec->rdata[1], &flags)) return -1;
                if ((size_t)offset + 6 > max_res_len) return -1;
                res[offset++] = serial >> 24; res[offset++] = (serial >> 16) & 0xFF;
                res[offset++] = (serial >> 8) & 0xFF; res[offset++] = serial & 0xFF;
                res[offset++] = flags >> 8; res[offset++] = flags & 0xFF;
                if (encode_type_bitmap(res, max_res_len, &offset, &rec->rdata[2], rec->rdata_count - 2) != 0) return -1;
                break;
            }
            case 43: case 59: case 32768: case 32769: { // DS, CDS, TA, DLV
                if (rec->rdata_count < 4) return -1;
                uint16_t keytag;
                uint8_t alg, dtype;
                if (!parse_u16(rec->rdata[0], &keytag) ||
                    !dns_secalg_from_text(rec->rdata[1], &alg) ||   /* RFC 4034 5.3: a number or a mnemonic (A.1, A.2) */
                    !dns_dsdigest_from_text(rec->rdata[2], &dtype)) return -1;
                if ((size_t)offset + 4 > max_res_len) return -1;
                res[offset++] = keytag >> 8; res[offset++] = keytag & 0xFF;
                res[offset++] = alg;
                res[offset++] = dtype;
                
                size_t off = offset;
                if (decode_concat_hex_rdata(&rec->rdata[3], rec->rdata_count - 3, res, max_res_len, &off) != 0) return -1;
                offset = off;
                break;
            }
            case 57: // RKEY — wire format identical to DNSKEY/KEY
            case 25: case 48: case 60: { // KEY, DNSKEY, CDNSKEY
                if (rec->rdata_count < 3) return -1;
                uint16_t flags;
                uint8_t proto, alg;
                /* KEY, DNSKEY, CDNSKEY: numbers or mnemonics (RFC 2535 7.1, RFC 4034 2.2) as BIND 9.20 reads them; RKEY (BIND: flags 0 only) numbers */
                if (rec->type_code == 57 ? !parse_u16(rec->rdata[0], &flags) || !parse_u8(rec->rdata[1], &proto) || !parse_u8(rec->rdata[2], &alg)
                                          : !dns_keyflags_from_text(rec->rdata[0], &flags) || !dns_secproto_from_text(rec->rdata[1], &proto) ||
                                            !dns_secalg_from_text(rec->rdata[2], &alg)) return -1;
                if ((size_t)offset + 4 > max_res_len) return -1;
                res[offset++] = flags >> 8; res[offset++] = flags & 0xFF;
                res[offset++] = proto;
                res[offset++] = alg;
                /* KEY with both bits 0 and 1 of the flags set, the "no key" value: "there is no key information and the RR stops after the
                 * algorithm octet", and "nothing appears after the algorithm octet" in the text (RFC 2535 3.1.2, 7.1).  BIND 9.20 reads
                 * "KEY 49152 3 0" and refuses a key after it (extra input text); DNSKEY / CDNSKEY (RFC 4034 2.1) always have a key */
                if (rec->type_code == 25 && (flags & 0xC000) == 0xC000) {
                    if (rec->rdata_count != 3) return -1;
                    break;
                }
                if (rec->rdata_count < 4) return -1;

                size_t off = offset;
                if (decode_concat_b64_rdata(&rec->rdata[3], rec->rdata_count - 3, res, max_res_len, &off) != 0) return -1;
                offset = off;
                break;
            }
            case 58: { // TALINK (Trust Anchor LINK)
                if (rec->rdata_count < 2) return -1;
                /* X-37: TALINK は RFC 4034 §6.2 item 3 の一覧に無い: 大文字小文字を保つ */
                long w0 = write_uncompressed_name_ext(res, offset, max_res_len, rec->rdata[0], false);
                if (w0 < 0) return -1;
                offset += (size_t)w0;
                long w1 = write_uncompressed_name_ext(res, offset, max_res_len, rec->rdata[1], false);
                if (w1 < 0) return -1;
                offset += (size_t)w1;
                break;
            }
            case 67: case 68: { // HHIT, BRID (RFC 9886) — opaque base64 blob
                if (rec->rdata_count < 1) return -1;
                size_t off = offset;
                if (decode_concat_b64_rdata(rec->rdata, rec->rdata_count,
                                            res, max_res_len, &off) != 0) return -1;
                offset = (uint16_t)off;
                break;
            }
            case 128: { // NXNAME (RFC 9824 Compact Denial of Existence): 0-length RDATA
                break;
            }
            case 30: { // NXT (RFC 2535 §5.1): 非圧縮ドメイン名 + シンプルタイプビットマップ
                // rdata[0] = Next Domain Name (非圧縮、RFC 2535 §5.1 — 圧縮禁止)
                if (rec->rdata_count < 1) return -1;
                long w = write_uncompressed_name_ext(res, offset, max_res_len, rec->rdata[0], false);   /* D17-4 */
                if (w < 0) return -1;
                offset += (size_t)w;
                // Type Bit Map: ビット n がタイプ n に対応 (RFC 2535 §5.2)
                // NXT は type 1-127 のみ対応 (16バイト固定ではなく末尾ゼロをトリムした最小長)
                uint8_t nxt_bitmap[16] = {0};
                size_t nxt_max_byte = 0;
                for (int j = 1; j < rec->rdata_count; j++) {
                    /* a decimal number or a type mnemonic / TYPEnnn of 1-127, as BIND 9.20 fromtext_nxt() (an unknown name: "unknown"; 0 or above 127:
                     * "out of range"; they were left out of the map) */
                    const char *ts = rec->rdata[j];
                    char *te = NULL;
                    const long tn = (*ts >= '0' && *ts <= '9') ? strtol(ts, &te, 10) : -1;
                    const uint16_t tc = (te && *te == '\0') ? (tn > 127 ? 0 : (uint16_t)tn) : get_type_code(ts);
                    if (tc == 0 || tc > 127) return -1;
                    size_t byte_pos = (size_t)(tc / 8);
                    int bit_pos    = 7 - (tc % 8);
                    nxt_bitmap[byte_pos] |= (uint8_t)(1u << bit_pos);
                    if (byte_pos >= nxt_max_byte) nxt_max_byte = byte_pos + 1;
                }
                if (nxt_max_byte > 0) {
                    if ((size_t)offset + nxt_max_byte > max_res_len) return -1;
                    memcpy(&res[offset], nxt_bitmap, nxt_max_byte);
                    offset += nxt_max_byte;
                }
                break;
            }
            case 34: { // ATMA (ATM Forum af-dans-0152.000; 表記は BIND lib/dns/rdata/in_1/atma_34.c と同じ)
                // 1 トークン: '+' で始まれば E.164 (format 1, 十進数字)、それ以外は AESA (format 0, 16進)。
                // どちらも区切りの '.' を書ける (先頭・末尾・連続は不可)。
                if (rec->rdata_count != 1) return -1;
                const char *a = rec->rdata[0];
                bool e164 = (a[0] == '+');
                if (e164) a++;
                if ((size_t)offset + 1 > max_res_len) return -1;
                res[offset++] = e164 ? 1 : 0;
                bool last_period = true;
                int hi = -1;
                size_t n = 0;
                for (; *a; a++) {
                    if (*a == '.') {
                        if (last_period) return -1;
                        last_period = true;
                        continue;
                    }
                    last_period = false;
                    if (e164) {
                        if (*a < '0' || *a > '9') return -1;
                        if ((size_t)offset + 1 > max_res_len) return -1;
                        res[offset++] = (uint8_t)*a;
                    } else {
                        int v = hex_char_to_val(*a);
                        if (v < 0) return -1;
                        if (hi < 0) { hi = v; continue; }
                        if ((size_t)offset + 1 > max_res_len) return -1;
                        res[offset++] = (uint8_t)((hi << 4) | v);
                        hi = -1;
                    }
                    n++;
                }
                if (n == 0 || last_period || hi >= 0) return -1;
                break;
            }
            case 38: { // A6 (RFC 2874 §3, deprecated by RFC 6563)
                // rdata[0] = prefix-length (0-128)
                // rdata[1] = IPv6 address suffix (prefix_len==0 なら完全アドレス)
                // rdata[2] = prefix name (domain name, prefix_len>0 のときのみ)
                if (rec->rdata_count < 1) return -1;
                uint8_t prefix_len;
                if (!parse_u8(rec->rdata[0], &prefix_len) || prefix_len > 128) return -1;
                if ((size_t)offset + 1 > max_res_len) return -1;
                res[offset++] = prefix_len;
                // サフィックスバイト数: ceil((128 - prefix_len) / 8)
                size_t suffix_bytes = (size_t)((128 - prefix_len + 7) / 8);
                if (suffix_bytes > 0) {
                    if (rec->rdata_count < 2) return -1;
                    struct in6_addr addr6;
                    if (inet_pton(AF_INET6, rec->rdata[1], &addr6) != 1) return -1;
                    // サフィックスは完全IPv6アドレスの下位 suffix_bytes バイト
                    size_t addr_off = 16 - suffix_bytes;
                    if ((size_t)offset + suffix_bytes > max_res_len) return -1;
                    memcpy(&res[offset], &addr6.s6_addr[addr_off], suffix_bytes);
                    res[offset] &= (uint8_t)(0xFFu >> (prefix_len % 8));   /* the bits inside the prefix are 0 (RFC 2874 3.1.1; BIND fromtext_in_a6() masks them) */
                    offset += suffix_bytes;
                }
                // プレフィックス名 (prefix_len > 0 のとき必須, 非圧縮)
                if (prefix_len > 0) {
                    /* (the text is "len suffix name"; with a prefix of 128 there is no suffix: "len name") */
                    const int ni = suffix_bytes > 0 ? 2 : 1;
                    if (rec->rdata_count <= ni) return -1;
                    const char *pfx_name = rec->rdata[ni];
                    long w = write_uncompressed_name_ext(res, offset, max_res_len, pfx_name, false);   /* D17-4 */
                    if (w < 0) return -1;
                    offset += (size_t)w;
                }
                break;
            }
            case 259: { // DOA (draft-durand-doa-over-dns-03 3.2, 3.3; IANA type 259): Digital Object Architecture
                // rdata[0] = DOA-ENTERPRISE (uint32, decimal)
                // rdata[1] = DOA-TYPE      (uint32, decimal)
                // rdata[2] = DOA-LOCATION  (uint8,  decimal)
                // rdata[3] = DOA-MEDIA-TYPE (quoted string, e.g. "" or "text/plain")
                // rdata[4..] = DOA-DATA (base64)
                if (rec->rdata_count < 4) return -1;
                uint32_t doa_ent, doa_type;
                uint8_t  doa_loc;
                if (!parse_u32(rec->rdata[0], &doa_ent) || !parse_u32(rec->rdata[1], &doa_type) || !parse_u8(rec->rdata[2], &doa_loc)) return -1;
                const char *media   = rec->rdata[3];
                size_t      mlen    = strlen(media);
                if (mlen > 255) return -1;
                if ((size_t)offset + 10 + mlen > max_res_len) return -1;
                res[offset++] = (doa_ent  >> 24) & 0xFF;
                res[offset++] = (doa_ent  >> 16) & 0xFF;
                res[offset++] = (doa_ent  >>  8) & 0xFF;
                res[offset++] =  doa_ent         & 0xFF;
                res[offset++] = (doa_type >> 24) & 0xFF;
                res[offset++] = (doa_type >> 16) & 0xFF;
                res[offset++] = (doa_type >>  8) & 0xFF;
                res[offset++] =  doa_type        & 0xFF;
                res[offset++] = doa_loc;
                res[offset++] = (uint8_t)mlen;
                if (mlen > 0) {
                    memcpy(&res[offset], media, mlen);
                    offset += mlen;
                }
                /* DOA-DATA: base64, white space allowed inside, or a single "-" when it is empty (draft-durand-doa-over-dns-03 3.3).
                 * The field is not optional: BIND 9.20 refuses "DOA 0 1 2 \"\"" (unexpected end of input) and "- AAAA" (extra input) */
                if (rec->rdata_count < 5) return -1;
                if (strcmp(rec->rdata[4], "-") == 0) {
                    if (rec->rdata_count != 5) return -1;
                } else {
                    size_t off = offset;
                    if (decode_concat_b64_rdata(&rec->rdata[4], rec->rdata_count - 4,
                                                res, max_res_len, &off) != 0) return -1;
                    offset = (uint16_t)off;
                }
                break;
            }
            default: {
                // [安全装置] 汎用フォーマット(generic_data)を持たず、ネイティブのシリアライズ方法も未定義のレコード
                // 低レイヤー関数であるためログ出力は行わず、上位層にエラー状態のみを伝播させる
                return -1;
            }
        }
    }
    
    uint16_t rdlength = offset - rdlength_idx - 2;
    res[rdlength_idx] = rdlength >> 8; res[rdlength_idx+1] = rdlength & 0xFF;
    
    *offset_ptr = offset;
    return 0;
}

// ============================================================================
// EDNS 処理 (process_dns_query から切り出し)
// ============================================================================

int parse_edns_opt(const uint8_t *req, size_t req_len,
                    uint16_t qdcount, uint16_t ancount_req,
                    uint16_t nscount_req, uint16_t arcount_req,
                    edns_info_t *edns) {
    /* B3 phase 3: not a memset of the whole struct, which wrote the 16 KiB of ede_list for every query (9.5 % of a worker's time at
     * 600k qps).  edns_info_reset() clears every field a reader can see; an ede_list entry is written whole below before ede_count
     * counts it, and every reader stops at ede_count. */
    edns_info_reset(edns);
    edns->udp_payload_size = 512;

    int opt_rr_count = 0;
    size_t scan_offset = DNS_HEADER_SIZE;
    for (int i = 0; i < qdcount + ancount_req + nscount_req + arcount_req; i++) {
        if (scan_offset >= req_len) break;
        bool is_opt = (i >= qdcount + ancount_req + nscount_req);
        
        size_t rr_name_start = scan_offset;
        while (scan_offset < req_len) {
            uint8_t raw = req[scan_offset];
            uint8_t label_type = raw & 0xC0;
            if (label_type == 0xC0) { scan_offset += 2; break; }
            else if (label_type == 0x00) {
                uint8_t len = raw;
                if (len > 63) return -1;
                if (len == 0) { scan_offset++; break; }
                if (scan_offset + len + 1 > req_len) return -1;
                scan_offset += len + 1;
            } else {
                return -1;
            }
        }
        size_t rr_name_len = scan_offset - rr_name_start;
        
        if (i < qdcount) {
            scan_offset += 4;
        } else {
            if (scan_offset + 10 <= req_len) {
                uint16_t rtype = (req[scan_offset] << 8) | req[scan_offset+1];
                uint16_t rclass = (req[scan_offset+2] << 8) | req[scan_offset+3];
                uint32_t ttl = ((uint32_t)req[scan_offset+4] << 24) |
                               ((uint32_t)req[scan_offset+5] << 16) |
                               ((uint32_t)req[scan_offset+6] << 8) |
                               req[scan_offset+7];
                uint16_t rdlen = (req[scan_offset+8] << 8) | req[scan_offset+9];
                
                if (!is_opt && rtype == 41) return -1; // RFC 6891 §6.1.1: OPT only allowed in Additional section
                if (is_opt && rtype == 41) {
                    if (rr_name_len != 1 || req[rr_name_start] != 0) return -1; // RFC 6891 §6.1.2: OPT owner MUST be 0 (root)
                    opt_rr_count++;
                    if (opt_rr_count > 1) return -1; // RFC 6891 §6.1.1: 複数OPT RRはFORMERR
                    edns->present = true;
                    edns->udp_payload_size = rclass;
                    edns->ext_rcode = (ttl >> 24) & 0xFF;
                    edns->version = (ttl >> 16) & 0xFF;
                    edns->dnssec_ok = (ttl & 0x00008000) != 0;
                    edns->compact_answers_ok = (ttl & 0x00004000) != 0;
                    
                    size_t rdata_offset = scan_offset + 10;
                    size_t rdata_end = rdata_offset + rdlen;
                    if (rdata_end > req_len) return -1; // Truncated OPT record
                    
                    while (rdata_offset < rdata_end) {
                        /* RFC 6891 s6.1.2: the RDATA is a sequence of {code, length, data}; BIND's OPT fromwire refuses an option
                         * that overruns it and the 1-3 octets that cannot hold a header (FORMERR). Marked here instead of a -1
                         * because dag reads responses with this function and wants the options before the bad one (review low L4
                         * dns_wire.c [2]) */
                        if (rdata_end - rdata_offset < 4) { edns->has_opt_overrun = true; break; }
                        uint16_t opt_code = (req[rdata_offset] << 8) | req[rdata_offset+1];
                        uint16_t opt_len = (req[rdata_offset+2] << 8) | req[rdata_offset+3];
                        rdata_offset += 4;
                        if (opt_len > rdata_end - rdata_offset) { edns->has_opt_overrun = true; break; }
                        
                        if (opt_code == 10) { // DNS Cookie
                            if (edns->has_cookie || edns->has_malformed_cookie) {
                                // RFC 7873 §5.2: 最初の COOKIE のみを採用し、以降は無視
                                rdata_offset += opt_len;
                                continue;
                            }
                            if (opt_len == 8 || (opt_len >= 16 && opt_len <= 40)) {
                                edns->has_cookie = true;
                                memcpy(edns->client_cookie, req + rdata_offset, 8);
                                if (opt_len > 8) {
                                    edns->server_cookie_len = opt_len - 8;
                                    if (edns->server_cookie_len > sizeof(edns->server_cookie))
                                        edns->server_cookie_len = sizeof(edns->server_cookie);
                                    memcpy(edns->server_cookie, req + rdata_offset + 8, edns->server_cookie_len);
                                }
                            } else {
                                edns->has_malformed_cookie = true;
                            }
                        } else if (opt_code == 15) { // Extended DNS Error
                            if (opt_len >= 2) {
                                if (edns->ede_count < MAX_EDE_COUNT) {
                                    parsed_ede_t *ede = &edns->ede_list[edns->ede_count++];
                                    ede->code = (req[rdata_offset] << 8) | req[rdata_offset+1];
                                    ede->text[0] = '\0';
                                    if (opt_len > 2) {
                                        size_t text_len = opt_len - 2;
                                        if (text_len >= sizeof(ede->text)) {
                                            text_len = sizeof(ede->text) - 1;
                                        }
                                        memcpy(ede->text, req + rdata_offset + 2, text_len);
                                        ede->text[text_len] = '\0';
                                    }
                                }
                            }
                        } else if (opt_code == 3) { // NSID
                            edns->has_nsid_query = true;
                        } else if (opt_code == 11) { // edns-tcp-keepalive
                            /* RFC 7828 s3.2.1: a query carries it with OPTION-LENGTH 0; anything else is FORMERR (the server
                             * checks it; a response has a TIMEOUT, so this function only marks it) (review low L4 dns_wire.c [3]) */
                            if (opt_len != 0) edns->has_keepalive_nonzero = true;
                            if (edns->has_keepalive_query) {
                                rdata_offset += opt_len;
                                continue;
                            }
                            edns->has_keepalive_query = true;
                        } else if (opt_code == 21) {
                            edns->saw_invalid_mqtype_response_in_query = true;
                        } else if (opt_code == 20) {
                            if (edns->has_mqtype_query) {
                                edns->mqtype_query_duplicated = true;
                            } else {
                                edns->has_mqtype_query = true;
                                if (opt_len % 2 == 0) {
                                    int count = opt_len / 2;
                                    edns->mqtype_count = 0;
                                    /* every QTx is checked by the server (RFC 10029 3.3), also those past the 16 kept here */
                                    edns->mqtype_wire_off = (uint16_t)rdata_offset;
                                    edns->mqtype_wire_count = (uint16_t)count;
                                    for (int k = 0; k < count && edns->mqtype_count < 16; k++) {
                                        edns->mqtypes[edns->mqtype_count++] = (req[rdata_offset + k*2] << 8) | req[rdata_offset + k*2 + 1];
                                    }
                                }
                            }
                        } else if (opt_code == 8) { // EDNS Client Subnet (RFC 7871)
                            if (edns->has_ecs || edns->has_malformed_ecs) {
                                rdata_offset += opt_len;
                                continue;
                            }
                            /* RFC 7871 §6: FAMILY、SOURCE/SCOPE の範囲、ADDRESS の長さとパディングが不正なら
                             * FORMERR (§7.2.1)。RFC 6891 §7: オプションの不正は OPT 付きの FORMERR にするので、
                             * ここでは -1 (OPT 自体が使えない) にせず印だけ付けて解析を続ける。*/
                            bool ecs_ok = opt_len >= 4;
                            uint16_t family = 0;
                            uint8_t source_prefix = 0, scope_prefix = 0;
                            size_t expected_addr_len = 0, actual_addr_len = 0;
                            if (ecs_ok) {
                                family = (req[rdata_offset] << 8) | req[rdata_offset + 1];
                                source_prefix = req[rdata_offset + 2];
                                scope_prefix = req[rdata_offset + 3];
                                expected_addr_len = (source_prefix + 7) / 8;
                                actual_addr_len = opt_len - 4;
                                if (family != 1 && family != 2) ecs_ok = false;
                                else if (family == 1 && source_prefix > 32) ecs_ok = false;
                                else if (family == 2 && source_prefix > 128) ecs_ok = false;
                                else if (scope_prefix != 0) ecs_ok = false;
                                else if (actual_addr_len != expected_addr_len) ecs_ok = false;
                            }
                            if (ecs_ok && source_prefix % 8 != 0) {
                                uint8_t pad_mask = (uint8_t)((1u << (8 - (source_prefix % 8))) - 1);
                                uint8_t last_byte = req[rdata_offset + 4 + expected_addr_len - 1];
                                if ((last_byte & pad_mask) != 0) ecs_ok = false;
                            }
                            if (!ecs_ok) {
                                edns->has_malformed_ecs = true;
                                rdata_offset += opt_len;
                                continue;
                            }
                            edns->has_ecs = true;
                            edns->ecs_family = family;
                            edns->ecs_source_prefix = source_prefix;
                            edns->ecs_scope_prefix = scope_prefix;
                            memset(edns->ecs_addr, 0, sizeof(edns->ecs_addr));
                            size_t copy_len = actual_addr_len > sizeof(edns->ecs_addr) ? sizeof(edns->ecs_addr) : actual_addr_len;
                            if (copy_len > 0) {
                                memcpy(edns->ecs_addr, req + rdata_offset + 4, copy_len);
                            }
                        } else if (opt_code == EDNS_OPTION_EXPIRE) {
                            // RFC 7314 §2: 問い合わせは長さ 0、§3: 応答は長さ 4 (秒, ネットワークバイトオーダ)。
                            // それ以外の長さは無視する。
                            if (opt_len == 0) {
                                edns->has_expire_query = true;
                            } else if (opt_len == 4 && !edns->has_expire_value) {
                                edns->has_expire_value = true;
                                edns->expire_value = ((uint32_t)req[rdata_offset] << 24) |
                                                     ((uint32_t)req[rdata_offset + 1] << 16) |
                                                     ((uint32_t)req[rdata_offset + 2] << 8) |
                                                     (uint32_t)req[rdata_offset + 3];
                            }
                        } else if (opt_code == EDNS_OPTION_KARIDNS_EXT) { // 65153
                            if (opt_len == 5) {
                                edns->has_karidns_ext = true;
                                edns->karidns_ext_version = req[rdata_offset];
                                edns->karidns_ext_hash = ((uint32_t)req[rdata_offset + 1] << 24) |
                                                         ((uint32_t)req[rdata_offset + 2] << 16) |
                                                         ((uint32_t)req[rdata_offset + 3] << 8)  |
                                                         ((uint32_t)req[rdata_offset + 4]);
                            }
                        }
                        rdata_offset += opt_len;
                    }
                }
                scan_offset += 10 + rdlen;
            } else {
                break; // パケットが切り詰められている場合は安全に抜ける
            }
        }
    }
    return 0;
}

bool dns_find_opt_rr(const uint8_t *msg, size_t msg_len, size_t *opt_off, size_t *opt_len) {
    if (!msg || msg_len < DNS_HEADER_SIZE) return false;
    uint16_t qd = (uint16_t)((msg[4] << 8) | msg[5]);
    uint32_t rrs = (uint32_t)((msg[6] << 8) | msg[7]) + (uint32_t)((msg[8] << 8) | msg[9]) +
                   (uint32_t)((msg[10] << 8) | msg[11]);
    size_t off = DNS_HEADER_SIZE;
    for (uint16_t i = 0; i < qd; i++) {
        if (skip_wire_name(msg, msg_len, off, &off) != 0 || off + 4 > msg_len) return false;
        off += 4;
    }
    for (uint32_t i = 0; i < rrs; i++) {
        size_t start = off;
        if (skip_wire_name(msg, msg_len, off, &off) != 0 || off + 10 > msg_len) return false;
        uint16_t type = (uint16_t)((msg[off] << 8) | msg[off + 1]);
        uint16_t rdlen = (uint16_t)((msg[off + 8] << 8) | msg[off + 9]);
        off += 10;
        if (off + rdlen > msg_len) return false;
        off += rdlen;
        if (type == 41) {
            if (opt_off) *opt_off = start;
            if (opt_len) *opt_len = off - start;
            return true;
        }
    }
    return false;
}

void dns_init_response_header(uint8_t *res, const uint8_t *req, uint8_t rcode, bool aa) {
    res[0] = req[0];
    res[1] = req[1];
    /* RFC 1035 §4.1.1: QR=1、OPCODE と RD は問い合わせから。AA は権威データを返すときだけ。
     * TC は応答側で決める (問い合わせの TC は引き継がない)。
     * QUERY 以外 (NOTIFY、UPDATE、NOTIMP の opcode) の応答は RD も CD も写さない: BIND 9.20 の dns_message_reply() は
     * QUERY のときだけ RD と CD を残す (RFC 1996 §4.7、RFC 2136 §3.8 の応答は ID と OPCODE を写すだけ)。*/
    const bool query = ((req[2] >> 3) & 0x0F) == 0;
    res[2] = (uint8_t)(0x80 | (req[2] & 0x78) | (query ? (req[2] & 0x01) : 0) | (aa ? 0x04 : 0));
    /* RA=0 (再帰しない)、Z=0 (RFC 1035 §4.1.1)、AD=0 (RFC 4035 §3.1.6: 検証しないので立てない)。
     * CD は §3.1.6 では権威応答でクリアが SHOULD だが、BIND と同じくエコーする (AUDIT_FINDINGS §8 の決定)。*/
    res[3] = (uint8_t)((query ? (req[3] & 0x10) : 0) | (rcode & 0x0F));
}

edns_req_err_t edns_request_mqtype_check(const edns_info_t *edns) {
    /* RFC 10029 §3.3: MQTYPE-Response in a query, or MQTYPE-Query twice */
    return edns->saw_invalid_mqtype_response_in_query || edns->mqtype_query_duplicated ? EDNS_REQ_MQTYPE : EDNS_REQ_OK;
}

edns_req_err_t edns_request_xfr_mqtype_check(const edns_info_t *edns) {
    /* RFC 10029 §3.3: "An MQTYPE-Query option in a query where the primary question is a non-data RRTYPE (e.g., ANY, AXFR)" -- AXFR and IXFR are
     * QTYPEs, not data (RFC 6895 §3.1), so any MQTYPE-Query in a transfer request; the other errors first, as the query path finds them */
    const edns_req_err_t e = edns_request_mqtype_check(edns);
    return e != EDNS_REQ_OK ? e : edns->has_mqtype_query ? EDNS_REQ_MQTYPE_XFR : EDNS_REQ_OK;
}

edns_req_err_t edns_request_option_check(const edns_info_t *edns) {
    /* 長さが不正な COOKIE (RFC 7873 §5.2.2)、不正な ECS (RFC 7871 §6、§7.2.1)、長さのある edns-tcp-keepalive (RFC 7828 §3.2.1)。
     * BADVERS の後: オプションの意味はバージョンごとに決まる (RFC 6891 §6.1.3) */
    return edns->has_malformed_cookie ? EDNS_REQ_COOKIE : edns->has_malformed_ecs ? EDNS_REQ_ECS
         : edns->has_keepalive_nonzero ? EDNS_REQ_KEEPALIVE : EDNS_REQ_OK;
}

const char *edns_req_err_text(edns_req_err_t e) {
    switch (e) {
        case EDNS_REQ_OPT_UNUSABLE: return "the OPT record cannot be used (owner name, section, number or RDATA)";
        case EDNS_REQ_OPT_OVERRUN: return "an EDNS option overruns the OPT RDATA";
        case EDNS_REQ_MQTYPE: return "invalid MQTYPE-Query option (RFC 10029 3.3)";
        case EDNS_REQ_COOKIE: return "malformed COOKIE option (RFC 7873 5.2.2)";
        case EDNS_REQ_ECS: return "malformed EDNS Client Subnet option (RFC 7871 6)";
        case EDNS_REQ_KEEPALIVE: return "edns-tcp-keepalive with a length in a query (RFC 7828 3.2.1)";
        case EDNS_REQ_MQTYPE_XFR: return "an MQTYPE-Query option with a QTYPE that is not data (RFC 10029 3.3)";
        case EDNS_REQ_OK: break;
    }
    return "";
}

size_t dns_truncate_keep_opt(uint8_t *res, size_t res_len, size_t q_end) {
    if (!res || res_len < DNS_HEADER_SIZE) return res_len;
    if (q_end < DNS_HEADER_SIZE || q_end > res_len) q_end = DNS_HEADER_SIZE;
    size_t opt_off = 0, opt_len = 0;
    bool has_opt = dns_find_opt_rr(res, res_len, &opt_off, &opt_len) && opt_off >= q_end;
    res[6] = 0; res[7] = 0;   /* ANCOUNT */
    res[8] = 0; res[9] = 0;   /* NSCOUNT */
    res[10] = 0; res[11] = 0; /* ARCOUNT */
    if (!has_opt) return q_end;
    memmove(res + q_end, res + opt_off, opt_len);
    res[11] = 1;
    return q_end + opt_len;
}

// ============================================================================
// dns_record_preparse_cache
// ============================================================================
void dns_record_preparse_cache(struct zone_arena_s *arena, dns_record_t *rec) {
    if (!rec || !rec->rdata_count) return;

    rec->name_wire = NULL;
    rec->name_wire_len = 0;
    memset(&rec->cache, 0, sizeof(rec->cache));
    if (rec->name && arena) {
        uint8_t tmp_name[256];
        long wlen = write_uncompressed_name_ext(tmp_name, 0, sizeof(tmp_name), rec->name, false);
        if (wlen > 0) {
            uint8_t *name_buf = arena_alloc(arena, (size_t)wlen);
            if (name_buf) {
                memcpy(name_buf, tmp_name, (size_t)wlen);
                rec->name_wire = name_buf;
                rec->name_wire_len = (uint16_t)wlen;
            }
        }
    }
    
    rec->is_cached = false;
    
    switch (rec->type_code) {
        case 1: // A
            if (rec->rdata_count >= 1 && rec->rdata[0] && inet_pton(AF_INET, rec->rdata[0], &rec->cache.a.addr) == 1) rec->is_cached = true;
            break;
        case 28: // AAAA
            if (rec->rdata_count >= 1 && rec->rdata[0] && inet_pton(AF_INET6, rec->rdata[0], &rec->cache.aaaa.addr) == 1) rec->is_cached = true;
            break;
        case 2: case 3: case 4: case 5: case 7: case 8: case 9: case 12: case 23: case 39: { // NS, MD, MF, CNAME, MB, MG, MR, PTR, NSAP-PTR, DNAME
            if (rec->rdata_count >= 1 && rec->rdata[0] && arena) {
                uint8_t tmp_wire[256];
                long wlen = write_uncompressed_name_ext(tmp_wire, 0, sizeof(tmp_wire), rec->rdata[0], false);
                if (wlen > 0) {
                    uint8_t *wire_buf = arena_alloc(arena, (size_t)wlen);
                    if (wire_buf) {
                        memcpy(wire_buf, tmp_wire, (size_t)wlen);
                        rec->cache.name.wire_name = wire_buf;
                        rec->cache.name.wire_name_len = (uint16_t)wlen;
                        rec->is_cached = true;
                    }
                }
            }
            break;
        }
        case 56: // NINFO — cache identical to TXT
        case 261: case 262: // RESINFO, WALLET — cache identical to TXT
        case 16: case 99: case 258: { // TXT, SPF, AVC
            if (rec->rdata_count > 0 && arena) {
                size_t required = 0;
                for (int j = 0; j < rec->rdata_count; j++) {
                    if (!rec->rdata[j]) continue;
                    size_t len = strlen(rec->rdata[j]);
                    size_t chunks = (len + 254) / 255;
                    if (chunks == 0) chunks = 1;
                    required += chunks + len;
                }
                if (required > 0 && required <= 65535) {
                    uint8_t *txt_buf = arena_alloc(arena, required);
                    if (txt_buf) {
                        size_t off = 0;
                        for (int j = 0; j < rec->rdata_count; j++) {
                            if (!rec->rdata[j]) continue;
                            size_t len = strlen(rec->rdata[j]);
                            const char *str = rec->rdata[j];
                            if (len == 0) {
                                txt_buf[off++] = 0;
                            } else {
                                while (len > 0) {
                                    size_t chunk_len = (len > 255) ? 255 : len;
                                    txt_buf[off++] = (uint8_t)chunk_len;
                                    memcpy(&txt_buf[off], str, chunk_len);
                                    off += chunk_len;
                                    str += chunk_len;
                                    len -= chunk_len;
                                }
                            }
                        }
                        rec->cache.txt.wire_data = txt_buf;
                        rec->cache.txt.wire_len = (uint16_t)required;
                        rec->is_cached = true;
                    }
                }
            }
            break;
        }
        case 6: // SOA
            if (rec->rdata_count >= 7 && rec->rdata[0] && rec->rdata[1] && rec->rdata[2] &&
                rec->rdata[3] && rec->rdata[4] && rec->rdata[5] && rec->rdata[6]) {
                rec->cache.soa.mname = rec->rdata[0];
                rec->cache.soa.rname = rec->rdata[1];
                rec->cache.soa.serial = strtoul(rec->rdata[2], NULL, 10);
                rec->cache.soa.refresh = parse_ttl_value(rec->rdata[3]);
                rec->cache.soa.retry = parse_ttl_value(rec->rdata[4]);
                rec->cache.soa.expire = parse_ttl_value(rec->rdata[5]);
                rec->cache.soa.minimum = parse_ttl_value(rec->rdata[6]);
                rec->cache.soa.mname_wire = NULL;
                rec->cache.soa.mname_wire_len = 0;
                rec->cache.soa.rname_wire = NULL;
                rec->cache.soa.rname_wire_len = 0;

                uint32_t s = rec->cache.soa.serial;
                uint32_t ref = rec->cache.soa.refresh;
                uint32_t ret = rec->cache.soa.retry;
                uint32_t exp = rec->cache.soa.expire;
                uint32_t min = rec->cache.soa.minimum;
                rec->cache.soa.numbers_wire[0] = (s >> 24) & 0xFF;   rec->cache.soa.numbers_wire[1] = (s >> 16) & 0xFF;
                rec->cache.soa.numbers_wire[2] = (s >> 8) & 0xFF;    rec->cache.soa.numbers_wire[3] = s & 0xFF;
                rec->cache.soa.numbers_wire[4] = (ref >> 24) & 0xFF; rec->cache.soa.numbers_wire[5] = (ref >> 16) & 0xFF;
                rec->cache.soa.numbers_wire[6] = (ref >> 8) & 0xFF;  rec->cache.soa.numbers_wire[7] = ref & 0xFF;
                rec->cache.soa.numbers_wire[8] = (ret >> 24) & 0xFF; rec->cache.soa.numbers_wire[9] = (ret >> 16) & 0xFF;
                rec->cache.soa.numbers_wire[10] = (ret >> 8) & 0xFF; rec->cache.soa.numbers_wire[11] = ret & 0xFF;
                rec->cache.soa.numbers_wire[12] = (exp >> 24) & 0xFF; rec->cache.soa.numbers_wire[13] = (exp >> 16) & 0xFF;
                rec->cache.soa.numbers_wire[14] = (exp >> 8) & 0xFF;  rec->cache.soa.numbers_wire[15] = exp & 0xFF;
                rec->cache.soa.numbers_wire[16] = (min >> 24) & 0xFF; rec->cache.soa.numbers_wire[17] = (min >> 16) & 0xFF;
                rec->cache.soa.numbers_wire[18] = (min >> 8) & 0xFF;  rec->cache.soa.numbers_wire[19] = min & 0xFF;

                if (arena) {
                    uint8_t m_wire[256], r_wire[256];
                    long mw = write_uncompressed_name_ext(m_wire, 0, sizeof(m_wire), rec->rdata[0], false);
                    long rw = write_uncompressed_name_ext(r_wire, 0, sizeof(r_wire), rec->rdata[1], false);
                    if (mw > 0 && rw > 0) {
                        uint8_t *mbuf = arena_alloc(arena, (size_t)mw);
                        uint8_t *rbuf = arena_alloc(arena, (size_t)rw);
                        if (mbuf && rbuf) {
                            memcpy(mbuf, m_wire, (size_t)mw);
                            memcpy(rbuf, r_wire, (size_t)rw);
                            rec->cache.soa.mname_wire = mbuf;
                            rec->cache.soa.mname_wire_len = (uint16_t)mw;
                            rec->cache.soa.rname_wire = rbuf;
                            rec->cache.soa.rname_wire_len = (uint16_t)rw;
                        }
                    }
                }
                rec->is_cached = true;
            }
            break;
        case 15: // MX
            if (rec->rdata_count >= 2 && rec->rdata[0] && rec->rdata[1]) {
                if (parse_u16(rec->rdata[0], &rec->cache.mx.pref)) {
                    rec->cache.mx.target = rec->rdata[1];
                    rec->cache.mx.target_wire = NULL;
                    rec->cache.mx.target_wire_len = 0;
                    if (arena) {
                        uint8_t tmp_wire[256];
                        long wlen = write_uncompressed_name_ext(tmp_wire, 0, sizeof(tmp_wire), rec->rdata[1], false);
                        if (wlen > 0) {
                            uint8_t *wire_buf = arena_alloc(arena, (size_t)wlen);
                            if (wire_buf) {
                                memcpy(wire_buf, tmp_wire, (size_t)wlen);
                                rec->cache.mx.target_wire = wire_buf;
                                rec->cache.mx.target_wire_len = (uint16_t)wlen;
                            }
                        }
                    }
                    rec->is_cached = true;
                }
            }
            break;
        case 24: // SIG — cache identical to RRSIG
        case 46: // RRSIG
            if (rec->rdata_count >= 9 && rec->rdata[0] && rec->rdata[1] && rec->rdata[2] &&
                rec->rdata[3] && rec->rdata[4] && rec->rdata[5] && rec->rdata[6] &&
                rec->rdata[7] && rec->rdata[8]) {
                if (dns_secalg_from_text(rec->rdata[1], &rec->cache.rrsig.algorithm) &&
                    parse_u8(rec->rdata[2], &rec->cache.rrsig.labels) &&
                    parse_u16(rec->rdata[6], &rec->cache.rrsig.key_tag) &&
                    parse_u32(rec->rdata[3], &rec->cache.rrsig.orig_ttl) &&
                    dns_dnssec_time_from_text(rec->rdata[4], &rec->cache.rrsig.sig_exp) &&
                    dns_dnssec_time_from_text(rec->rdata[5], &rec->cache.rrsig.sig_inc)) {
                    rec->cache.rrsig.type_covered = get_type_code(rec->rdata[0]);
                    rec->cache.rrsig.signer = rec->rdata[7];
                    rec->cache.rrsig.signature = NULL; 
                    rec->cache.rrsig.signature_len = 0;

                    // 転送・UPDATE 由来 (R-33) は generic_data をそのまま書き出すので、署名のデコードは不要
                    if (arena && !rec->generic_data) {
                        size_t b64_len = strlen(rec->rdata[8]);
                        for (int i = 9; i < rec->rdata_count; i++) {
                            if (rec->rdata[i]) b64_len += strlen(rec->rdata[i]);
                        }
                        size_t max_dec_len = b64_len * 3 / 4 + 4;
                        uint8_t *dec_buf = arena_alloc(arena, max_dec_len);
                        if (dec_buf) {
                            size_t real_len = 0;   /* 入出力: decode_concat_b64_rdata() はこの位置から書き込む */
                            if (decode_concat_b64_rdata(&rec->rdata[8], rec->rdata_count - 8, dec_buf, max_dec_len, &real_len) == 0) {
                                rec->cache.rrsig.signature = dec_buf;
                                rec->cache.rrsig.signature_len = real_len;
                            }
                        }
                    }
                    rec->is_cached = true;
                }
            }
            break;
        case 33: // SRV
            if (rec->rdata_count >= 4 && rec->rdata[0] && rec->rdata[1] && rec->rdata[2] && rec->rdata[3]) {
                if (parse_u16(rec->rdata[0], &rec->cache.srv.priority) &&
                    parse_u16(rec->rdata[1], &rec->cache.srv.weight) &&
                    parse_u16(rec->rdata[2], &rec->cache.srv.port)) {
                    rec->cache.srv.target = rec->rdata[3];
                    rec->cache.srv.target_wire = NULL;
                    rec->cache.srv.target_wire_len = 0;
                    if (arena) {
                        uint8_t tmp_wire[256];
                        long wlen = write_uncompressed_name_ext(tmp_wire, 0, sizeof(tmp_wire), rec->rdata[3], false);
                        if (wlen > 0) {
                            uint8_t *wire_buf = arena_alloc(arena, (size_t)wlen);
                            if (wire_buf) {
                                memcpy(wire_buf, tmp_wire, (size_t)wlen);
                                rec->cache.srv.target_wire = wire_buf;
                                rec->cache.srv.target_wire_len = (uint16_t)wlen;
                            }
                        }
                    }
                    rec->is_cached = true;
                }
            }
            break;
    }
}

// ============================================================================
// Protocol Buffers Encoder (Minimal, Dependency-Free)
// ============================================================================
size_t pb_encode_varint(uint8_t *out, size_t out_cap, uint64_t value) {
    size_t i = 0;
    while (value >= 0x80) {
        if (i >= out_cap) return 0;
        out[i++] = (uint8_t)((value & 0x7F) | 0x80);
        value >>= 7;
    }
    if (i >= out_cap) return 0;
    out[i++] = (uint8_t)(value & 0x7F);
    return i;
}

size_t pb_encode_tag(uint8_t *out, size_t out_cap, uint32_t field_no, uint8_t wire_type) {
    uint64_t tag = ((uint64_t)field_no << 3) | (wire_type & 0x07);
    return pb_encode_varint(out, out_cap, tag);
}

size_t pb_encode_bytes_field(uint8_t *out, size_t out_cap, uint32_t field_no,
                              const uint8_t *data, size_t data_len) {
    size_t tag_len = pb_encode_tag(out, out_cap, field_no, PB_WT_LEN);
    if (tag_len == 0) return 0;
    size_t len_len = pb_encode_varint(out + tag_len, out_cap - tag_len, data_len);
    if (len_len == 0) return 0;
    size_t total = tag_len + len_len + data_len;
    if (total > out_cap) return 0;
    if (data_len > 0 && data) {
        memcpy(out + tag_len + len_len, data, data_len);
    }
    return total;
}

size_t pb_encode_varint_field(uint8_t *out, size_t out_cap, uint32_t field_no, uint64_t value) {
    size_t tag_len = pb_encode_tag(out, out_cap, field_no, PB_WT_VARINT);
    if (tag_len == 0) return 0;
    size_t val_len = pb_encode_varint(out + tag_len, out_cap - tag_len, value);
    if (val_len == 0) return 0;
    return tag_len + val_len;
}

size_t pb_encode_fixed32_field(uint8_t *out, size_t out_cap, uint32_t field_no, uint32_t value) {
    size_t tag_len = pb_encode_tag(out, out_cap, field_no, PB_WT_FIXED32);
    if (tag_len == 0 || tag_len + 4 > out_cap) return 0;
    out[tag_len + 0] = (uint8_t)(value & 0xFF);
    out[tag_len + 1] = (uint8_t)((value >> 8) & 0xFF);
    out[tag_len + 2] = (uint8_t)((value >> 16) & 0xFF);
    out[tag_len + 3] = (uint8_t)((value >> 24) & 0xFF);
    return tag_len + 4;
}

bool wire_question_name_compressed(const uint8_t *buf, size_t len) {
    size_t offset = DNS_HEADER_SIZE;
    while (offset < len) {
        uint8_t l = buf[offset];
        if (l == 0) return false;
        if ((l & 0xC0) == 0xC0) return true;
        if (l > 63) return false; // 0x40/0x80 の種類は別の検査 (skip_wire_name) で弾く
        offset += 1 + (size_t)l;
    }
    return false;
}

/* BIND 9.20 getquestions() (lib/dns/message.c) over the question section of req: true when it is good; *n_read is the number of questions read before
 * the first bad one (all of them when it is good), *end (when not NULL) the offset after them.  The header is there (req_len >= 12). */
static bool question_section_walk(const uint8_t *req, size_t req_len, uint16_t *n_read, size_t *end) {
    const uint8_t opcode = (req[2] >> 3) & 0x0F;
    const uint16_t qd = (uint16_t)((req[4] << 8) | req[5]);
    *n_read = 0;
    if (end) *end = DNS_HEADER_SIZE;
    if (qd == 0) return true;
    if (qd > DNS_MAX_QUESTIONS) return false;   /* KariDNS: no opcode has a use for that many (RFC 9619), so they are not read */
    if (qd == 1) {
        /* One question, every ordinary query (C1-c): the same verdict as the general walk below, reached without writing the name as text and without a
         * second walk for wire_question_name_compressed().  The name must be a run of labels of at most 63 octets ended by the root, 255 octets or less
         * in all (RFC 1035 §2.3.4, §3.1), inside the message, and not compressed (X-15, RFC 1035 §4.1.4: a pointer, or a 0x40 / 0x80 label type, fails
         * here as it fails there); no name of 255 octets or less can overflow DNS_NAME_TEXT_SIZE in text form (expand_wire_name_to_buffer()). */
        size_t p = DNS_HEADER_SIZE, wire_len = 0;
        for (;;) {
            if (p >= req_len) return false;
            const uint8_t l = req[p];
            if (l > 63) return false;
            wire_len += 1u + l;
            if (wire_len > 255) return false;
            p += 1u + l;
            if (l == 0) break;
        }
        if (p + 4 > req_len) return false;
        const uint16_t cls = (uint16_t)((req[p + 2] << 8) | req[p + 3]);
        if ((opcode == 4 || opcode == 5) && (cls == 254 || cls == 255)) return false;   /* getquestions(): NOTIFY and UPDATE ask for no class NONE or ANY */
        *n_read = 1;
        if (end) *end = p + 4;
        return true;
    }
    if (wire_question_name_compressed(req, req_len)) return false;   /* KariDNS: X-15, RFC 1035 §4.1.4 */
    char first[DNS_NAME_TEXT_SIZE], name[DNS_NAME_TEXT_SIZE];
    uint64_t seen[65536 / 64];                          /* the types asked for the one name (QDCOUNT > 1) */
    uint16_t first_class = 0;
    size_t p = DNS_HEADER_SIZE;
    for (uint16_t i = 0; i < qd; i++) {
        size_t next;
        char *nb = i == 0 ? first : name;
        if (expand_wire_name_to_buffer(req, req_len, p, &next, nb, DNS_NAME_TEXT_SIZE) < 0 || next + 4 > req_len) return false;
        const uint16_t type = (uint16_t)((req[next] << 8) | req[next + 1]);
        const uint16_t cls = (uint16_t)((req[next + 2] << 8) | req[next + 3]);
        bool ok = !((opcode == 4 || opcode == 5) && (cls == 254 || cls == 255));   /* getquestions(): NOTIFY and UPDATE ask for no class NONE or ANY */
        if (i == 0) {
            first_class = cls;
            if (qd > 1) memset(seen, 0, sizeof(seen));
        } else {
            /* getquestions(): one name, one class, and no type twice */
            ok = ok && strcasecmp(first, name) == 0 && cls == first_class && !(seen[type / 64] & (1ULL << (type % 64)));
        }
        if (!ok) return false;
        if (qd > 1) seen[type / 64] |= 1ULL << (type % 64);
        p = next + 4;
        *n_read = (uint16_t)(i + 1);
        if (end) *end = p;
    }
    return true;
}

bool dns_question_section_ok(const uint8_t *req, size_t req_len) {
    uint16_t n;
    return req && req_len >= DNS_HEADER_SIZE && question_section_walk(req, req_len, &n, NULL);
}

uint16_t dns_error_qd_echo(const uint8_t *req, size_t req_len) {
    dns_qsection_t qs;
    dns_question_section_check(req, req_len, &qs);
    return qs.echo;
}

void dns_question_section_check(const uint8_t *req, size_t req_len, dns_qsection_t *out) {
    out->ok = false;
    out->echo = 0;
    out->n_read = 0;
    out->read_end = DNS_HEADER_SIZE;
    if (!req || req_len < DNS_HEADER_SIZE) return;
    uint16_t n;
    out->ok = question_section_walk(req, req_len, &n, &out->read_end);
    out->n_read = n;
    const uint8_t opcode = (req[2] >> 3) & 0x0F;
    /* dns_message_reply(): a question section only for QUERY and NOTIFY; UPDATE keeps its zone section (it clears from the prerequisites) */
    if (opcode != 0 && opcode != 4 && opcode != 5) return;
    out->echo = out->ok || opcode == 5 ? n : 0;         /* (UPDATE: the zone names read before the bad one) */
}

/* ---- the shape of an AXFR / IXFR request (dns_wire.h) ---- */

const char *xfr_shape_text(xfr_shape_t s) {
    switch (s) {
        case XFR_SHAPE_OK: return "well formed";
        case XFR_SHAPE_SHORT: return "shorter than a DNS header";
        case XFR_SHAPE_TOO_LONG: return "request too long";
        case XFR_SHAPE_RESPONSE: return "QR is set";
        case XFR_SHAPE_OPCODE: return "OPCODE is not QUERY";
        case XFR_SHAPE_RCODE: return "RCODE is not NOERROR";
        case XFR_SHAPE_QDCOUNT: return "QDCOUNT is not 1";
        case XFR_SHAPE_QUESTION: return "malformed question";
        case XFR_SHAPE_QTYPE: return "the question is not AXFR or IXFR";
        case XFR_SHAPE_ANCOUNT: return "ANCOUNT is not 0";
        case XFR_SHAPE_NSCOUNT: return "unexpected NSCOUNT";
        case XFR_SHAPE_IXFR_SOA: return "the IXFR Authority record is not a SOA";
        case XFR_SHAPE_ADDITIONAL: return "malformed or unexpected Additional record";
        case XFR_SHAPE_TRAILING: return "trailing octets after the last record";
    }
    return "malformed request";
}

/* one RR at *p (RFC 1035 §3.2.1): the name, TYPE, CLASS, TTL, RDLENGTH and the RDATA, all inside the message; *p moves past it */
static bool xfr_shape_rr(const uint8_t *req, size_t req_len, size_t *p, size_t *start, uint16_t *type, size_t *rdata, size_t *rdlen) {
    size_t n;
    *start = *p;
    if (skip_wire_name(req, req_len, *p, &n) != 0 || n + 10 > req_len) return false;
    *type = (uint16_t)((req[n] << 8) | req[n + 1]);
    *rdlen = (size_t)((req[n + 8] << 8) | req[n + 9]);
    *rdata = n + 10;
    if (*rdata + *rdlen > req_len) return false;
    *p = *rdata + *rdlen;
    return true;
}

xfr_shape_t xfr_request_shape(const uint8_t *req, size_t req_len, uint16_t *qtype, size_t *q_end, uint32_t *ixfr_serial) {
    if (!req || req_len < DNS_HEADER_SIZE) return XFR_SHAPE_SHORT;
    if (req_len > XFR_REQUEST_MAX_LEN) return XFR_SHAPE_TOO_LONG;
    /* RFC 5936 §2.1.1: OPCODE 0 and RCODE 0 (a NOTIFY or UPDATE with the question of a transfer is not one) */
    if (req[2] & 0x80) return XFR_SHAPE_RESPONSE;
    if (((req[2] >> 3) & 0x0F) != 0) return XFR_SHAPE_OPCODE;
    if ((req[3] & 0x0F) != 0) return XFR_SHAPE_RCODE;
    const uint16_t qd = (uint16_t)((req[4] << 8) | req[5]);
    const uint16_t an = (uint16_t)((req[6] << 8) | req[7]);
    const uint16_t ns = (uint16_t)((req[8] << 8) | req[9]);
    const uint16_t ar = (uint16_t)((req[10] << 8) | req[11]);
    if (qd != 1) return XFR_SHAPE_QDCOUNT;                 /* §2.1.2: exactly one question */
    size_t p;
    if (wire_question_name_compressed(req, req_len) || skip_wire_name(req, req_len, DNS_HEADER_SIZE, &p) != 0 || p + 4 > req_len)
        return XFR_SHAPE_QUESTION;
    const uint16_t qt = (uint16_t)((req[p] << 8) | req[p + 1]);
    p += 4;
    const size_t qend = p;
    if (qt != 252 && qt != 251) return XFR_SHAPE_QTYPE;
    if (an != 0) return XFR_SHAPE_ANCOUNT;                 /* §2.1.3 */
    uint32_t serial = 0;
    if (qt == 252) {
        if (ns != 0) return XFR_SHAPE_NSCOUNT;             /* §2.1.4 */
    } else {
        /* RFC 1995 §3: the Authority section holds the SOA of the client's version of the zone (one RR) */
        size_t start, rdata, rdlen;
        uint16_t type;
        if (ns != 1) return XFR_SHAPE_NSCOUNT;
        size_t q = p;
        if (!xfr_shape_rr(req, req_len, &q, &start, &type, &rdata, &rdlen) || type != 6 ||
            !ixfr_request_client_serial(req, req_len, p, &serial))
            return XFR_SHAPE_IXFR_SOA;
        p = q;
    }
    /* RFC 5936 §2.1.5: an OPT RR and a TSIG or SIG(0) RR may be present (RFC 6891 §6.1.1: at most one OPT; RFC 8945 §5.1: the TSIG is the last RR) */
    unsigned n_opt = 0;
    for (uint16_t i = 0; i < ar; i++) {
        size_t start, rdata, rdlen;
        uint16_t type;
        if (!xfr_shape_rr(req, req_len, &p, &start, &type, &rdata, &rdlen)) return XFR_SHAPE_ADDITIONAL;
        if (type == 41) {
            if (++n_opt > 1 || rdata != start + 11 || req[start] != 0) return XFR_SHAPE_ADDITIONAL;   /* the owner is the root (RFC 6891 §6.1.2) */
            size_t o = rdata;                              /* the options (code, length, data) fill the RDATA exactly */
            while (o < rdata + rdlen) {
                if (o + 4 > rdata + rdlen) return XFR_SHAPE_ADDITIONAL;
                o += 4 + (size_t)((req[o + 2] << 8) | req[o + 3]);
                if (o > rdata + rdlen) return XFR_SHAPE_ADDITIONAL;
            }
        } else if ((type == 250 || type == 24) && i == (uint16_t)(ar - 1)) {
            /* the TSIG / SIG(0) of the request: it is verified by the TSIG code, the shape is all that is checked here */
        } else {
            return XFR_SHAPE_ADDITIONAL;
        }
    }
    if (p != req_len) return XFR_SHAPE_TRAILING;
    if (qtype) *qtype = qt;
    if (q_end) *q_end = qend;
    if (ixfr_serial) *ixfr_serial = serial;
    return XFR_SHAPE_OK;
}

// ============================================================================
// 高速クエリQuestion部パースヘルパー (UDP/TCP共通)
// ============================================================================
bool parse_query_question_fast(const uint8_t *buf, size_t len, char *qname, size_t qname_size,
                               uint16_t *qtype, uint16_t *qclass, size_t *question_end) {
    if (!buf || len <= DNS_HEADER_SIZE || !qname || qname_size == 0) {
        if (qname && qname_size > 0) qname[0] = '\0';
        if (qtype) *qtype = 0;
        if (qclass) *qclass = 1;
        if (question_end) *question_end = DNS_HEADER_SIZE;
        return false;
    }

    size_t offset = DNS_HEADER_SIZE;
    size_t written = 0;
    bool qname_completed = false;
    bool too_long = false;
    size_t wire_len = 1; // 終端のルートラベル

    while (offset < len) {
        uint8_t label_len = buf[offset];
        if (label_len == 0) {
            offset++;
            qname_completed = true;
            break;
        }
        if ((label_len & 0xC0) == 0xC0) {
            // X-15: 質問の名前はメッセージ最初の名前なので、圧縮ポインタは「前に現れた名前」を
            // 指せない (RFC 1035 §4.1.4)。以前はポインタの手前で名前を終えて、別の (短い) 名前として
            // ログ・振り分けに渡していた。不正な名前として扱い、エンジンが FORMERR を返す。
            break;
        }
        // RFC 1035 s2.3.4: max label length is 63 octets
        if (label_len > 63 || offset + 1 + label_len > len) {
            break;
        }
        offset++;
        wire_len += 1 + (size_t)label_len;
        if (wire_len > 255) { // RFC 1035 §2.3.4
            too_long = true;
            break;
        }
        // 正規形 (dns_label_to_text)。ゾーンデータの名前と同じ規則で書くので、そのまま比較できる。
        // 入りきらない名前は切り詰めずに失敗させる (切り詰めた名前は別の名前に一致しうる)。
        size_t n = (written + 1 < qname_size)
                       ? dns_label_to_text(&buf[offset], label_len, &qname[written], qname_size - written - 1)
                       : (size_t)-1;
        if (n == (size_t)-1 || written + n + 1 >= qname_size) {
            too_long = true;
            break;
        }
        written += n;
        qname[written++] = '.';
        offset += label_len;
    }

    if (!qname_completed || too_long) {
        if (qname && qname_size > 0) qname[0] = '\0';
        if (qtype) *qtype = 0;
        if (qclass) *qclass = 1;
        if (question_end) *question_end = offset;
        return false;
    }

    if (written == 0) {
        if (qname_size < 2) {
            qname[0] = '\0';
            return false;
        }
        qname[written++] = '.'; // ルート
    }
    qname[written] = '\0';

    if (offset + 4 <= len) {
        if (qtype) *qtype = (uint16_t)((buf[offset] << 8) | buf[offset + 1]);
        if (qclass) *qclass = (uint16_t)((buf[offset + 2] << 8) | buf[offset + 3]);
        offset += 4;
        if (question_end) *question_end = offset;
        return true;
    }

    if (qtype) *qtype = 0;
    if (qclass) *qclass = 1;
    if (question_end) *question_end = offset;
    return false;
}


/* ============================================================================
 * Extended AXFR records: the one encoder (see dns_wire.h)
 * ============================================================================ */

#define XEXT_SCRATCH 65535u

void xext_init(xext_t *x, const char *zone, xext_emit_fn emit, void *ud) {
    memset(x, 0, sizeof(*x));
    x->zone = zone;
    x->emit = emit;
    x->ud = ud;
}

void xext_free(xext_t *x) {
    free(x->scratch);
    x->scratch = NULL;
}

static int xext_emit_blob(xext_t *x, uint16_t type, const uint8_t *data, size_t len) {
    if (len > 0xFFFF) return -1;
    dns_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.name = (char *)x->zone;
    rec.type_code = type;
    rec.class_val = DNS_CLASS_KARIDNS_EXT;
    rec.class_str = "KARIDNS";
    rec.generic_data = (uint8_t *)data;
    rec.generic_len = (uint16_t)len;
    return x->emit(x->ud, &rec);
}

static uint8_t *xext_buf(xext_t *x) {
    if (!x->scratch) x->scratch = malloc(XEXT_SCRATCH);
    return x->scratch;
}

int xext_select(xext_t *x, const char *loc_tag, const char *ecs_tag) {
    const char *r_loc = loc_tag ? loc_tag : "";
    if (strcasecmp(r_loc, x->cur_loc ? x->cur_loc : "") != 0) {
        if (xext_emit_blob(x, DNS_TYPE_KARIDNS_LOC_STATE, (const uint8_t *)r_loc, strlen(r_loc)) < 0) return -1;
        x->cur_loc = loc_tag;
    }
    const char *r_ecs = ecs_tag ? ecs_tag : "";
    if (strcasecmp(r_ecs, x->cur_ecs ? x->cur_ecs : "") != 0) {
        if (xext_emit_blob(x, DNS_TYPE_KARIDNS_ECS_STATE, (const uint8_t *)r_ecs, strlen(r_ecs)) < 0) return -1;
        x->cur_ecs = ecs_tag;
    }
    return 0;
}

int xext_finish(xext_t *x) {
    if (x->cur_loc && *x->cur_loc) {
        if (xext_emit_blob(x, DNS_TYPE_KARIDNS_LOC_STATE, (const uint8_t *)"", 0) < 0) return -1;
        x->cur_loc = NULL;
    }
    if (x->cur_ecs && *x->cur_ecs) {
        if (xext_emit_blob(x, DNS_TYPE_KARIDNS_ECS_STATE, (const uint8_t *)"", 0) < 0) return -1;
        x->cur_ecs = NULL;
    }
    return 0;
}

size_t pack_tag_def_rdata(uint8_t *buf, size_t buf_cap, const ecs_tag_def_t *def) {
  if (!def || !buf) return 0;
  size_t tag_len = strlen(def->tag) + 1;
  if (tag_len + 2 > buf_cap) return 0;
  memcpy(buf, def->tag, tag_len);
  size_t off = tag_len;
  buf[off++] = (def->cidr_count >> 8) & 0xFF;
  buf[off++] = def->cidr_count & 0xFF;
  for (int j = 0; j < def->cidr_count; j++) {
    size_t c_len = strlen(def->cidrs[j].cidr) + 1;
    if (off + c_len > buf_cap) return 0;
    memcpy(buf + off, def->cidrs[j].cidr, c_len);
    off += c_len;
  }
  return off;
}

int xext_emit_tagdef(xext_t *x, bool ecs, const ecs_tag_def_t *def) {
    uint8_t *buf = xext_buf(x);
    if (!buf) return -1;
    size_t dlen = pack_tag_def_rdata(buf, XEXT_SCRATCH, def);
    if (dlen == 0) return -1;      /* a definition that does not fit one RR: the transfer fails rather than serving a different zone */
    return xext_emit_blob(x, ecs ? DNS_TYPE_KARIDNS_ECS_TAGDEF : DNS_TYPE_KARIDNS_LOC_TAGDEF, buf, dlen);
}

int xext_emit_trusted(xext_t *x, char *const *list, int count) {
    if (count <= 0 || !list) return 0;
    uint8_t *buf = xext_buf(x);
    if (!buf) return -1;
    if (count > 255) count = 255;
    /* review dns_wire.c [4]: the count byte is written last and counts the entries that were emitted; an entry that does not fit fails the
     * transfer (like xext_emit_tagdef) rather than serving a shorter trusted list */
    size_t off = 1;
    unsigned emitted = 0;
    for (int i = 0; i < count; i++) {
        if (!list[i]) continue;
        size_t slen = strlen(list[i]);
        if (slen > 255) slen = 255;
        if (off + 1 + slen > XEXT_SCRATCH) return -1;
        buf[off++] = (uint8_t)slen;
        memcpy(&buf[off], list[i], slen);
        off += slen;
        emitted++;
    }
    if (emitted == 0) return 0;
    buf[0] = (uint8_t)emitted;
    return xext_emit_blob(x, DNS_TYPE_KARIDNS_ECS_TRUSTED, buf, off);
}

int xext_emit_locdef(xext_t *x, const char code[2], uint8_t prefix_bits, const uint8_t network[4]) {
    uint8_t b[7];
    b[0] = (uint8_t)code[0];
    b[1] = (uint8_t)code[1];
    b[2] = prefix_bits;
    memcpy(&b[3], network, 4);
    return xext_emit_blob(x, DNS_TYPE_KARIDNS_TINYDNS_LOCDEF, b, sizeof(b));
}

int xext_emit_soa_set(xext_t *x, uint16_t n) {
    uint8_t b[3];
    b[0] = 0x01;                        /* bit 0: the opening and closing SOA is not zone data */
    b[1] = (uint8_t)(n >> 8);
    b[2] = (uint8_t)n;
    return xext_emit_blob(x, DNS_TYPE_KARIDNS_SOA_SET, b, sizeof(b));
}

int xext_emit_settings(xext_t *x, const char *text, size_t len) {
    if (!text || len == 0 || len > KARIDNS_SETTINGS_MAX) return -1;
    return xext_emit_blob(x, DNS_TYPE_KARIDNS_SETTINGS, (const uint8_t *)text, len);
}

/* The wrapper record around the RR written at tmp_wire[0, tmp_off) (owner, fixed fields, RDATA compressed against
 * tmp_wire itself): the original TYPE / CLASS / TTL / RDATA, the tinydns location and time stamp. */
bool wrap_tinydns_wire(const uint8_t *tmp_wire, uint16_t tmp_off, const char loc[2], int64_t tinydns_ttd,
                       bool countdown, const char *name, uint32_t ttl_value,
                       dns_record_t *out_wrap, uint8_t *wrap_buf, size_t wrap_buf_cap) {
  size_t p = 0;
  if (skip_wire_name(tmp_wire, tmp_off, 0, &p) != 0) return false;
  if (p + 10 > tmp_off) return false;
  uint16_t orig_type = (tmp_wire[p] << 8) | tmp_wire[p+1];
  uint16_t orig_class = (tmp_wire[p+2] << 8) | tmp_wire[p+3];
  uint32_t orig_ttl = ((uint32_t)tmp_wire[p+4] << 24) | ((uint32_t)tmp_wire[p+5] << 16) | ((uint32_t)tmp_wire[p+6] << 8) | tmp_wire[p+7];
  uint16_t orig_rdlen = (tmp_wire[p+8] << 8) | tmp_wire[p+9];
  if (p + 10 + orig_rdlen > tmp_off) return false;
  const uint8_t *orig_rdata = &tmp_wire[p+10];

  size_t total_wrap_len = 21 + orig_rdlen;
  if (total_wrap_len > wrap_buf_cap) return false;

  wrap_buf[0] = (orig_type >> 8) & 0xFF;
  wrap_buf[1] = orig_type & 0xFF;
  wrap_buf[2] = (orig_class >> 8) & 0xFF;
  wrap_buf[3] = orig_class & 0xFF;
  wrap_buf[4] = (orig_ttl >> 24) & 0xFF;
  wrap_buf[5] = (orig_ttl >> 16) & 0xFF;
  wrap_buf[6] = (orig_ttl >> 8) & 0xFF;
  wrap_buf[7] = orig_ttl & 0xFF;
  wrap_buf[8] = (uint8_t)loc[0];
  wrap_buf[9] = (uint8_t)loc[1];
  uint64_t ttd = (uint64_t)tinydns_ttd;
  for (int b = 0; b < 8; b++) {
    wrap_buf[10 + b] = (ttd >> ((7 - b) * 8)) & 0xFF;
  }
  wrap_buf[18] = countdown ? 1 : 0;
  wrap_buf[19] = (orig_rdlen >> 8) & 0xFF;
  wrap_buf[20] = orig_rdlen & 0xFF;
  if (orig_rdlen > 0) {
    memcpy(&wrap_buf[21], orig_rdata, orig_rdlen);
  }

  memset(out_wrap, 0, sizeof(*out_wrap));
  out_wrap->name = (char *)name;
  out_wrap->type_code = DNS_TYPE_KARIDNS_TINYDNS_WRAP;
  out_wrap->class_val = DNS_CLASS_KARIDNS_EXT;
  out_wrap->class_str = "KARIDNS";
  out_wrap->ttl_value = ttl_value;
  out_wrap->generic_data = wrap_buf;
  out_wrap->generic_len = total_wrap_len;
  return true;
}

bool wrap_tinydns_record(const dns_record_t *rec, dns_record_t *out_wrap, uint8_t *wrap_buf, size_t wrap_buf_cap) {
  if (!rec || !out_wrap || !wrap_buf) return false;
  /* review dns_wire.c [5]: the limit is 4096 octets of plain RDATA, the size of the wrap buffers of every caller (AXFR out, the PowerDNS
   * reader); a record that is larger (a huge TXT) is refused (false) and shows as a failed wrap, never as a cut-off record */
  uint8_t tmp_wire[4096];
  uint16_t tmp_off = 0;
  compress_ctx_t dummy_comp;
  memset(&dummy_comp, 0, sizeof(dummy_comp));
  compress_ctx_init_packet(&dummy_comp);
  if (serialize_dns_record(tmp_wire, sizeof(tmp_wire), &tmp_off, (dns_record_t *)rec, &dummy_comp, NULL, 0xFFFFFFFF) < 0) {
    return false;
  }
  return wrap_tinydns_wire(tmp_wire, tmp_off, rec->tinydns_loc, (int64_t)rec->tinydns_ttd, rec->tinydns_ttl_countdown,
                           rec->name, rec->ttl_value, out_wrap, wrap_buf, wrap_buf_cap);
}
