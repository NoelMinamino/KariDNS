#define OPENSSL_SUPPRESS_DEPRECATED 1
#include "dns_wire.h"

/* TSIG (RFC 8945), SIG(0) (RFC 2931 / RFC 3007) and the DNSKEY key tag.  The declarations are in dns_wire.h. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#endif
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include "dns_utils.h"
#include "dns_dnssec_key.h"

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

static _Thread_local time_t t_received_at;
void tsig_received_at(time_t when) { t_received_at = when; }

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
    uint64_t now = (key->fuzztime > 0) ? (uint64_t)key->fuzztime : t_received_at ? (uint64_t)t_received_at : (uint64_t)time(NULL);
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
