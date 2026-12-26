#define OPENSSL_SUPPRESS_DEPRECATED 1
#include "dns_edns_ecs.h"
#include "dns_server_internal.h"
#include "dns_tsig_acl.h"
#include "dns_siphash.h"
#include "dns_zone_image.h"

#include <arpa/inet.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dns_log.h"

_Atomic uint64_t g_ede_prohibited_total = 0;
_Atomic uint64_t g_ede_not_authoritative_total = 0;
_Atomic uint64_t g_ede_not_supported_total = 0;
_Atomic uint64_t g_ede_other_total = 0;

static uint8_t g_server_cookie_secret[SERVER_COOKIE_SECRET_LEN];

void init_server_cookie_secret(void) {
  arc4random_buf(g_server_cookie_secret, sizeof(g_server_cookie_secret));
  /* SipHash-2-4 self-test against the official reference test vector (key 00010203...0f, message 000102...0e, 15 bytes).  It runs here, not in main() of
   * dns_server_core.c, so that the SipHash helpers of dns_siphash.h are used in every binary that links this file: in a unit-test build of dns_server_core.c
   * (no main) the helpers of that translation unit were unused, and llvm-cov reports "mismatched data" for a function that is used in one binary and unused in
   * another (the coverage gate log: 6 functions). */
  static const uint64_t tv_key[2] = {0x0706050403020100ULL, 0x0f0e0d0c0b0a0908ULL};
  uint8_t tv_msg[15];
  for (int i = 0; i < 15; i++) tv_msg[i] = (uint8_t)i;
  uint64_t tv_result = dns_siphash24(tv_msg, sizeof(tv_msg), tv_key);
  if (tv_result != 0xa129ca6149be45e5ULL) {
    /* LCOV_EXCL_START */
    syslog(LOG_CRIT, "FATAL: SipHash-2-4 self-test failed (got %016llx, expected a129ca6149be45e5)", (unsigned long long)tv_result);
    abort();
    /* LCOV_EXCL_STOP */
  }
}

/* The client address as the octets RFC 9018 §4.4 hashes (4 or 16); 0 = not an IP literal (logged).  Parsed once per cookie operation, not once per
 * secret that is tried. */
static size_t cookie_client_addr(const char *client_ip, uint8_t out[16]) {
    const int fam = ip_text_parse(client_ip, out);   /* (the client's text: no inet_pton on the query path, dns_cidr.h) */
    if (fam == AF_INET) return 4;
    if (fam == AF_INET6) return 16;
    syslog(LOG_WARNING, "[Cookie] client_ip could not be parsed as IPv4/IPv6; refusing to bind cookie to address");
    return 0;
}

static void cookie_hash_addr(const uint8_t secret[SERVER_COOKIE_SECRET_LEN], const uint8_t *addr, size_t addr_len,
                             const uint8_t client_cookie[8], const uint8_t ver_rsvd_ts[8], uint8_t hash_out[8]) {
    /* RFC 9018 §4.4 input order: Client Cookie | Version | Reserved | Timestamp | Client-IP */
    uint8_t data[8 + 8 + 16];
    memcpy(data, client_cookie, 8);
    memcpy(data + 8, ver_rsvd_ts, 8);
    memcpy(data + 16, addr, addr_len);
    size_t data_len = 16 + addr_len;

    uint64_t key[2];
    dns_siphash_key_from_bytes(secret, key);
    uint64_t h = dns_siphash24(data, data_len, key);
    for (int i = 0; i < 8; i++) hash_out[i] = (uint8_t)(h >> (8 * i));   /* little-endian */
}

bool compute_server_cookie_hash(const uint8_t secret[SERVER_COOKIE_SECRET_LEN], const char *client_ip,
                                const uint8_t client_cookie[8], const uint8_t ver_rsvd_ts[8],
                                uint8_t hash_out[8]) {
    uint8_t addr[16];
    size_t addr_len = cookie_client_addr(client_ip, addr);
    if (addr_len == 0) return false;
    cookie_hash_addr(secret, addr, addr_len, client_cookie, ver_rsvd_ts, hash_out);
    return true;
}

static const uint8_t *cookie_active_secret(const server_config_t *cfg) {
    return (cfg && cfg->cookie_secret_count > 0) ? cfg->cookie_secrets[0] : g_server_cookie_secret;
}

bool generate_server_cookie(const server_config_t *cfg, const char *client_ip,
                            const uint8_t client_cookie[8], uint8_t server_cookie[SERVER_COOKIE_LEN],
                            uint32_t timestamp) {
    server_cookie[0] = SERVER_COOKIE_VERSION;
    server_cookie[1] = 0;   /* Reserved: MUST be zero on construction */
    server_cookie[2] = 0;
    server_cookie[3] = 0;
    server_cookie[4] = (uint8_t)((timestamp >> 24) & 0xFF);
    server_cookie[5] = (uint8_t)((timestamp >> 16) & 0xFF);
    server_cookie[6] = (uint8_t)((timestamp >> 8) & 0xFF);
    server_cookie[7] = (uint8_t)(timestamp & 0xFF);
    return compute_server_cookie_hash(cookie_active_secret(cfg), client_ip, client_cookie,
                                      server_cookie, server_cookie + 8);   /* one parse of the address */
}

void edns_set_answer_cookie(const server_config_t *cfg, const char *client_ip, edns_info_t *edns) {
    if (!edns || !edns->has_cookie) return;
    if (client_ip && generate_server_cookie(cfg, client_ip, edns->client_cookie, edns->server_cookie, (uint32_t)time(NULL))) {
        edns->server_cookie_len = SERVER_COOKIE_LEN;
    } else {
        edns->server_cookie_len = 0;
        edns->has_cookie = false;
    }
}

/* (inlined into both callers: the query path keeps a check without a test of say) */
static inline __attribute__((always_inline)) server_cookie_status_t cookie_check(bool say, const server_config_t *cfg, const char *client_ip,
                                            const uint8_t client_cookie[8],
                                            const uint8_t *server_cookie, size_t server_cookie_len,
                                            uint32_t now) {
    /* 0.7 M3: the debug 3 lines (security; say) tell why a server cookie was taken or not: lengths, the age and the number of the secret that matched,
     * never a cookie or a secret (logev_post(): one atomic load when no channel wants them) */
    if (!server_cookie || server_cookie_len != SERVER_COOKIE_LEN ||
        server_cookie[0] != SERVER_COOKIE_VERSION) {
        if (say) logev_post(LOGC_SECURITY, 3, client_ip, 0, "[Cookie] server cookie not valid: %zu octets%s (RFC 9018: 16 octets, version 1)", server_cookie ? server_cookie_len : 0,
                   server_cookie && server_cookie_len == SERVER_COOKIE_LEN ? ", another version" : "");
        return SERVER_COOKIE_INVALID;
    }

    /* RFC 9018 §4.3: all timestamp comparisons use RFC 1982 serial arithmetic (wrap-safe). */
    uint32_t ts = ((uint32_t)server_cookie[4] << 24) | ((uint32_t)server_cookie[5] << 16) |
                  ((uint32_t)server_cookie[6] << 8)  |  (uint32_t)server_cookie[7];
    int32_t age = (int32_t)(now - ts);          /* >0: cookie is `age` seconds old; <0: from the future */
    if (age > SERVER_COOKIE_VALID_PAST_SECS || age < -SERVER_COOKIE_VALID_FUTURE_SECS) {
        if (say) logev_post(LOGC_SECURITY, 3, client_ip, 0, "[Cookie] server cookie not valid: its time stamp is %u s %s (RFC 9018 4.3)",
                   age < 0 ? 0u - (uint32_t)age : (uint32_t)age,      /* (unsigned: -INT32_MIN has no int32_t) */
                   age < 0 ? "in the future" : "old");
        return SERVER_COOKIE_INVALID;
    }

    /* Reserved (bytes 1..3) is deliberately NOT required to be zero; it is hashed as received. */
    bool match = false;
    bool old_secret = false;
    int which = 0;
    uint8_t addr[16];
    size_t addr_len = cookie_client_addr(client_ip, addr);   /* parsed once for all the secrets */
    if (addr_len == 0) return SERVER_COOKIE_INVALID;
    if (cfg && cfg->cookie_secret_count > 0) {
        for (int i = 0; i < cfg->cookie_secret_count && !match; i++) {
            uint8_t expected[8];
            cookie_hash_addr(cfg->cookie_secrets[i], addr, addr_len, client_cookie, server_cookie, expected);
            match = (const_time_memcmp(server_cookie + 8, expected, 8) == 0);
            old_secret = match && i > 0;
            which = i;
        }
    } else {
        uint8_t expected[8];
        cookie_hash_addr(g_server_cookie_secret, addr, addr_len, client_cookie, server_cookie, expected);
        match = (const_time_memcmp(server_cookie + 8, expected, 8) == 0);
    }
    if (!match) {
        if (say) logev_post(LOGC_SECURITY, 3, client_ip, 0, "[Cookie] server cookie not valid: no cookie-secret (of %d) made it for this client", cfg && cfg->cookie_secret_count > 0 ? cfg->cookie_secret_count : 1);
        return SERVER_COOKIE_INVALID;
    }
    if (say) logev_post(LOGC_SECURITY, 3, client_ip, 0, "[Cookie] server cookie valid: made %d s ago with cookie-secret #%d%s", age, which + 1,
               age > SERVER_COOKIE_REFRESH_SECS || old_secret ? ", a new one is sent" : "");
    /* The query engine echoes a valid cookie back unless a new one is due.  One made with an older secret is accepted (rollover, RFC 9018
     * section 5) but answered with a new cookie from the current secret, so that the client moves over before that secret is removed. */
    return (age > SERVER_COOKIE_REFRESH_SECS || old_secret) ? SERVER_COOKIE_VALID_REFRESH : SERVER_COOKIE_VALID;
}

server_cookie_status_t verify_server_cookie(const server_config_t *cfg, const char *client_ip, const uint8_t client_cookie[8], const uint8_t *server_cookie, size_t server_cookie_len, uint32_t now) {
    return cookie_check(true, cfg, client_ip, client_cookie, server_cookie, server_cookie_len, now);
}

__attribute__((noinline)) bool server_cookie_valid(const server_config_t *cfg, const char *client_ip, const uint8_t client_cookie[8], const uint8_t *server_cookie, size_t server_cookie_len, uint32_t now) {
    return cookie_check(false, cfg, client_ip, client_cookie, server_cookie, server_cookie_len, now) != SERVER_COOKIE_INVALID;
}

void add_ede(edns_info_t *edns, bool enabled, uint16_t code, const char *text) {
    if (!enabled || !edns->present) return;
    if (edns->ede_count >= MAX_EDE_COUNT) return;

    edns->ede_list[edns->ede_count].code = code;
    if (text) {
        strlcpy(edns->ede_list[edns->ede_count].text, text, sizeof(edns->ede_list[0].text));
    } else {
        edns->ede_list[edns->ede_count].text[0] = '\0';
    }
    edns->ede_count++;

    switch (code) {
        case 18: atomic_fetch_add_explicit(&g_ede_prohibited_total, 1, memory_order_relaxed); break;
        case 20: atomic_fetch_add_explicit(&g_ede_not_authoritative_total, 1, memory_order_relaxed); break;
        case 21: atomic_fetch_add_explicit(&g_ede_not_supported_total, 1, memory_order_relaxed); break;
        case 0:  atomic_fetch_add_explicit(&g_ede_other_total, 1, memory_order_relaxed); break;
    }
}

/* pack_tag_def_rdata() and the 65406 wrapper encoders are in dns_wire.c (shared with karidns-dbloader, xext_*) */

/* I3 / F-60: room for `need` entries of esize octets in *arr, which holds `count` of them.  The array grows geometrically (doubling, at least 8),
 * not by the entries of one record, so that N records cost O(N).  *cap_inout is the number of entries the array holds; NULL, or a value below
 * the count (an array that was not grown here, e.g. one thaw_zone_arena() made), means "exactly the count". */
static bool xfr_array_room(void **arr, size_t esize, int count, int need, int *cap_inout) {
  int cap = (*arr && cap_inout && *cap_inout >= count) ? *cap_inout : count;
  if (need <= cap) return true;
  int ncap = cap < 4 ? 8 : cap;
  while (ncap < need) {
    if (ncap > INT_MAX / 2) return false;
    ncap *= 2;
  }
  void *n = realloc(*arr, (size_t)ncap * esize);
  if (!n) return false;
  *arr = n;
  if (cap_inout) *cap_inout = ncap;
  return true;
}

bool unpack_tag_def_rdata(const uint8_t *data, size_t len, ecs_tag_def_t **defs_out, int *count_out, int *cap_inout) {
  if (!data || len < 3 || !defs_out || !count_out) return false;
  size_t off = 0;
  const char *tag = (const char *)&data[off];
  size_t tag_len = strnlen(tag, len - off);
  if (off + tag_len + 1 + 2 > len) return false;
  off += tag_len + 1;
  uint16_t cidr_count = (data[off] << 8) | data[off + 1];
  off += 2;

  ecs_tag_def_t def;
  memset(&def, 0, sizeof(def));
  /* every CIDR text takes at least its NUL: a count the data cannot hold is refused before anything is allocated for it (65535 entries of 80 octets) */
  if (cidr_count > len - off) return false;
  def.tag = strdup(tag);
  if (!def.tag) return false;
  def.cidrs = (cidr_count > 0) ? calloc(cidr_count, sizeof(ecs_cidr_entry_t)) : NULL;
  if (cidr_count > 0 && !def.cidrs) goto fail;
  def.cidr_count = cidr_count;

  for (int j = 0; j < cidr_count; j++) {
    const char *cidr_str = (const char *)&data[off];
    size_t clen = off < len ? strnlen(cidr_str, len - off) : len;
    if (off >= len || off + clen + 1 > len) goto fail;
    def.cidrs[j].cidr = strdup(cidr_str);
    if (!def.cidrs[j].cidr) goto fail;
    cidr_entry_parse(&def.cidrs[j].parsed, def.cidrs[j].cidr);
    off += clen + 1;
  }

  /* I3: the array grows geometrically (xfr_array_room()) */
  /* (an array that is not there holds nothing, whatever the count and the capacity the caller kept say: the fuzzer found a transfer session whose
   * capacity outlived the array, and the store below went to NULL + 0) */
  int cur_count = *defs_out ? *count_out : 0;
  if (!xfr_array_room((void **)defs_out, sizeof(ecs_tag_def_t), cur_count, cur_count + 1, cap_inout)) goto fail;
  (*defs_out)[cur_count] = def;
  *count_out = cur_count + 1;
  return true;

fail:   /* the entries made so far (calloc: the ones not reached are NULL, free(NULL) is fine) */
  if (def.cidrs)
    for (int k = 0; k < cidr_count; k++) free(def.cidrs[k].cidr);
  free(def.cidrs);
  free(def.tag);
  return false;
}

bool unpack_trusted_resolvers_rdata(const uint8_t *data, size_t len, char ***resolvers_out, int *count_out, int *cap_inout) {
  if (!data || len < 1 || !resolvers_out || !count_out) return false;
  size_t off = 0;
  int count = data[off++];
  if (count <= 0) return true;

  int cur_count = *resolvers_out ? *count_out : 0;
  if (!xfr_array_room((void **)resolvers_out, sizeof(char *), cur_count, cur_count + count, cap_inout)) return false;
  *count_out = cur_count;

  for (int i = 0; i < count; i++) {
    if (off >= len) return false;   /* the count says more entries than the data holds */
    size_t slen = data[off++];
    if (off + slen > len) return false;
    char *s = malloc(slen + 1);
    if (!s) return false;
    memcpy(s, &data[off], slen);
    s[slen] = '\0';
    (*resolvers_out)[cur_count++] = s;
    *count_out = cur_count;
    off += slen;
  }
  return true;
}

bool unpack_tinydns_loc_rdata(const uint8_t *data, size_t len, tinydns_location_entry_t **locs_out, int *count_out, int *cap_inout) {
  /* Extended AXFR v2 の TYPE 65405: code(2) + prefix length in bits(1) + network(4) = 7 octets */
  if (!data || len != 7 || !locs_out || !count_out) return false;
  uint8_t prefix_bits = data[2];
  if (prefix_bits > 32) return false;

  tinydns_location_entry_t loc;
  memset(&loc, 0, sizeof(loc));
  loc.code[0] = (char)data[0];
  loc.code[1] = (char)data[1];
  loc.prefix_bits = prefix_bits;
  memcpy(loc.prefix, &data[3], 4);
  /* 受信側でもネットワーク部以外をクリアしておく (照合はマスク前提) */
  for (unsigned int i = 0; i < 4; i++) {
    unsigned int keep = (prefix_bits >= (i + 1) * 8) ? 8 : (prefix_bits > i * 8 ? prefix_bits - i * 8 : 0);
    loc.prefix[i] &= (uint8_t)(keep == 0 ? 0 : (0xFFu << (8 - keep)));
  }

  int cur_count = *locs_out ? *count_out : 0;
  if (!xfr_array_room((void **)locs_out, sizeof(tinydns_location_entry_t), cur_count, cur_count + 1, cap_inout)) return false;
  (*locs_out)[cur_count] = loc;
  *count_out = cur_count + 1;
  return true;
}

/* The same for an RR of an image (Extended AXFR out of a tinydns zone). image_serialize_rr() writes what
 * serialize_dns_record() does, so the wrapper carries the same bytes as wrap_tinydns_record() on the builder record. */
bool wrap_tinydns_image_rr(const zone_image_t *img, uint32_t rr, dns_record_t *out_wrap, uint8_t *wrap_buf,
                           size_t wrap_buf_cap) {
  if (!img || !out_wrap || !wrap_buf || rr >= img->n_rrs) return false;
  uint8_t tmp_wire[4096];
  uint16_t tmp_off = 0;
  compress_ctx_t dummy_comp;
  memset(&dummy_comp, 0, sizeof(dummy_comp));
  compress_ctx_init_packet(&dummy_comp);
  dummy_comp.keep_case = true;      /* (a part of a transfer: RFC 5936 §3.4) */
  uint32_t ttl = zone_image_rr_ttl(img, rr);
  if (image_serialize_rr(img, rr, tmp_wire, sizeof(tmp_wire), &tmp_off, &dummy_comp, NULL, ttl) < 0) {
    /* a tinydns RR is small; one that does not fit 4096 octets cannot be wrapped for Extended AXFR, and the transfer fails: say which */
    syslog(LOG_WARNING, "[AXFR] cannot wrap RR %u of type %u (%s) for Extended AXFR: more than %zu octets of wire format", (unsigned)rr,
           (unsigned)zone_image_rr_type(img, rr), zone_image_name_text(img, zone_image_rr_name(img, rr)), sizeof(tmp_wire));
    return false;
  }
  const zone_image_ext_t *ext = zone_image_rr_ext(img, rr);
  static const char no_loc[2] = { 0, 0 };
  const char *name = zone_image_str(img, ext && ext->alt_text_off ? ext->alt_text_off
                                                                  : zone_image_names(img)[zone_image_rr_name(img, rr)].text_off);
  return wrap_tinydns_wire(tmp_wire, tmp_off, ext ? ext->loc : no_loc, ext ? ext->ttd : 0,
                           ext && (ext->flags & ZONE_IMAGE_EXT_COUNTDOWN), name, ttl, out_wrap, wrap_buf, wrap_buf_cap);
}

/* 先頭から数えて a と b が一致しているビット数 (最大 max_bits)。 */
static uint8_t ecs_common_prefix_bits(const uint8_t *a, const uint8_t *b, uint8_t max_bits) {
    uint8_t n = 0;
    while (n + 8 <= max_bits && a[n / 8] == b[n / 8]) n += 8;
    if (n < max_bits) {
        uint8_t diff = (uint8_t)(a[n / 8] ^ b[n / 8]);
        uint8_t same = 0;
        while (same < 8 && !(diff & (0x80u >> same))) same++;
        n = (uint8_t)(n + same);
        if (n > max_bits) n = max_bits;
    }
    return n;
}

/* クライアントサブネットに対応するタグを返す (最初に一致したタグが勝つ)。
 * *out_scope_prefix には、ADDRESS/L に含まれる全アドレスが同じ判定 (同じタグ、または
 * どのタグにも一致しない) になる最短の L を書く。RFC 7871 §7.2.1: SCOPE PREFIX-LENGTH は
 * 応答が対象とするネットワークを示し、応答は互いに重なるプレフィックスを返してはならない
 * (MUST NOT overlap)。重なる定義は §7.2.1 の deaggregate と同じ考え方で分割する。
 *   - 一致した CIDR より前に調べた CIDR のうち、ADDRESS を含まないものについては、
 *     ADDRESS/L と交わらない長さ (共通プレフィックス長 + 1) が必要。
 *   - 一致した CIDR の内側なら、それより後の CIDR は判定に影響しない。
 *   - どれにも一致しない場合は、同じ FAMILY の全 CIDR が対象。
 * L は SOURCE PREFIX-LENGTH より長くなることがある (§7.2.1 で許される。呼び出し側で切り詰めない)。 */
/* resolve_ecs_subnet_tag() の 1 つの CIDR の判定。一致したら true。*scope は SCOPE PREFIX-LENGTH (上の説明) */
static bool ecs_cidr_step(const char *cidr_text, const cidr_entry_t *parsed, int af, const uint8_t *addr,
                          uint8_t family_bits, uint8_t *scope) {
    if (parsed->valid) {
        if (cidr_entry_match(parsed, af, addr)) {
            if (!parsed->is_any && parsed->prefix > *scope) *scope = parsed->prefix;
            return true;
        }
        if (parsed->family == af) {
            uint8_t cp = ecs_common_prefix_bits(addr, parsed->addr, parsed->prefix);
            if ((uint8_t)(cp + 1) > *scope) *scope = (uint8_t)(cp + 1);
        }
    } else if (cidr_text) {
        /* 解析できなかった定義は文字列で照合する。範囲が分からないので、
         * この定義が判定に関わる場合は FAMILY の全ビットを SCOPE にする。 */
        char ip_buf[INET6_ADDRSTRLEN];
        if (ip_text(af, addr, ip_buf) > 0 && match_cidr(ip_buf, cidr_text)) {
            *scope = family_bits;
            return true;
        }
        *scope = family_bits;
    }
    return false;
}

/* The tag definitions that apply: the zone statement's, else the server's (ECS tags or BIND location tags) */
static void tag_defs_pick(const server_config_t *cfg, const zone_config_t *zcfg, bool ecs, const ecs_tag_def_t **tags, int *count) {
    const ecs_tag_def_t *zt = zcfg ? (ecs ? zext(zcfg)->ecs_tags : zext(zcfg)->location_tags) : NULL;
    if (zt) {
        *tags = zt;
        *count = ecs ? zext(zcfg)->ecs_tag_count : zext(zcfg)->location_tag_count;
    } else {
        *tags = cfg ? (ecs ? cfg->ecs_tags : cfg->location_tags) : NULL;
        *count = cfg ? (ecs ? cfg->ecs_tag_count : cfg->location_tag_count) : 0;
    }
}

const char *resolve_ecs_subnet_tag(const zone_image_t *zone, const server_config_t *cfg, const zone_config_t *zcfg,
                                   const uint8_t *addr, uint16_t family, uint8_t *out_scope_prefix) {
    if (out_scope_prefix) *out_scope_prefix = 0;
    /* 定義の出どころの優先順位: ゾーンのデータ (イメージ) > ゾーンの設定 > サーバーの設定 */
    zone_image_tags_t zit;
    zone_image_tags_open(zone, ZONE_IMAGE_TAGS_ECS, &zit);
    const ecs_tag_def_t *tags = NULL;
    int tag_count = 0;
    if (zit.left == 0) {
        tag_defs_pick(cfg, zcfg, true, &tags, &tag_count);
        if (!tags || tag_count == 0) return NULL;
    }
    if (!addr) return NULL;

    int af = (family == 1) ? AF_INET : ((family == 2) ? AF_INET6 : -1);
    if (af == -1) return NULL;
    uint8_t family_bits = (af == AF_INET) ? 32 : 128;

    uint8_t scope = 0;
    const char *found = NULL;
    if (zit.left > 0) {
        zone_image_tag_t zt;
        const char *ctext;
        cidr_entry_t parsed;
        while (!found && zone_image_tags_next(&zit, &zt)) {
            while (zone_image_tag_next_cidr(&zt, &ctext, &parsed)) {
                if (ecs_cidr_step(ctext, &parsed, af, addr, family_bits, &scope)) {
                    found = zt.tag;
                    break;
                }
            }
        }
    } else {
        for (int i = 0; i < tag_count && !found; i++) {
            for (int j = 0; j < tags[i].cidr_count; j++) {
                const ecs_cidr_entry_t *ce = &tags[i].cidrs[j];
                if (ecs_cidr_step(ce->cidr, &ce->parsed, af, addr, family_bits, &scope)) {
                    found = tags[i].tag;
                    break;
                }
            }
        }
    }
    if (scope > family_bits) scope = family_bits;
    if (out_scope_prefix) *out_scope_prefix = scope;
    return found;
}

const char *resolve_bind_location_tag(const zone_image_t *zone, const server_config_t *cfg, const zone_config_t *zcfg,
                                      const char *client_ip) {
    if (!client_ip) return NULL;

    zone_image_tags_t zit;
    zone_image_tags_open(zone, ZONE_IMAGE_TAGS_LOCATION, &zit);
    const ecs_tag_def_t *tags = NULL;
    int tag_count = 0;
    if (zit.left == 0) {
        tag_defs_pick(cfg, zcfg, false, &tags, &tag_count);
        if (!tags || tag_count == 0) return NULL;
    }

    uint8_t addr_bytes[16];
    const int af = ip_text_parse(client_ip, addr_bytes);
    if (af == 0) return NULL;

    if (zit.left > 0) {
        zone_image_tag_t zt;
        const char *ctext;
        cidr_entry_t parsed;
        while (zone_image_tags_next(&zit, &zt)) {
            while (zone_image_tag_next_cidr(&zt, &ctext, &parsed)) {
                if (parsed.valid ? cidr_entry_match(&parsed, af, addr_bytes) : (ctext && match_cidr(client_ip, ctext)))
                    return zt.tag;
            }
        }
        return NULL;
    }
    for (int i = 0; i < tag_count; i++) {
        for (int j = 0; j < tags[i].cidr_count; j++) {
            const ecs_cidr_entry_t *ce = &tags[i].cidrs[j];
            if (ce->parsed.valid) {
                if (cidr_entry_match(&ce->parsed, af, addr_bytes)) {
                    return tags[i].tag;
                }
            } else if (ce->cidr && match_cidr(client_ip, ce->cidr)) {
                return tags[i].tag;
            }
        }
    }
    return NULL;
}

bool is_ecs_trusted_resolver(const zone_image_t *zone, const server_config_t *cfg,
                             const zone_config_t *zcfg, const char *client_ip) {
    if (!client_ip) return false;

    /* ゾーンのデータ (イメージ) に定義があればそれだけを使う */
    int count = 0;
    const acl_entry_t *parsed = zone_image_ecs_trusted(zone, &count);
    if (parsed && count > 0) return check_acl_bin(client_ip, parsed, count);

    parsed = (zcfg && zext(zcfg)->ecs_trusted_resolvers_parsed) ? zext(zcfg)->ecs_trusted_resolvers_parsed
                                                          : (cfg ? cfg->ecs_trusted_resolvers_parsed : NULL);
    count = (zcfg && zext(zcfg)->ecs_trusted_resolvers_parsed) ? zext(zcfg)->ecs_trusted_resolvers_count
                                                         : (cfg ? cfg->ecs_trusted_resolvers_count : 0);
    if (parsed && count > 0) {
        bool match = check_acl_bin(client_ip, parsed, count);
        /* B8: the list of a database zone (settings text) is bounded by acl-ceiling, as the ACLs of such a zone are: the resolver must
         * also be inside the ceiling's address list (no ceiling configured: nobody).  The list of karidns.conf is not bounded. */
        if (match && zcfg && zext(zcfg)->ecs_trusted_resolvers_parsed && zext(zcfg)->db_acl_ceiling)
            match = db_ceiling_allows_address(cfg, client_ip);
        return match;
    }

    char **resolvers = (zcfg && zext(zcfg)->ecs_trusted_resolvers) ? zext(zcfg)->ecs_trusted_resolvers
                                                             : (cfg ? cfg->ecs_trusted_resolvers : NULL);
    count = (zcfg && zext(zcfg)->ecs_trusted_resolvers) ? zext(zcfg)->ecs_trusted_resolvers_count
                                                   : (cfg ? cfg->ecs_trusted_resolvers_count : 0);
    if (!resolvers || count == 0) return false;
    bool match = check_acl(client_ip, resolvers, count);
    if (match && zcfg && zext(zcfg)->ecs_trusted_resolvers && zext(zcfg)->db_acl_ceiling)
        match = db_ceiling_allows_address(cfg, client_ip);
    return match;
}

void tinydns_resolve_client_location(const zone_image_t *zone, const char *client_ip,
                                     char out_loc[2]) {
    out_loc[0] = 0;
    out_loc[1] = 0;
    int location_count = 0;
    const tinydns_location_entry_t *locations = zone_image_locations(zone, &location_count);
    if (location_count == 0 || !client_ip) return;

    uint8_t a[16];
    if (ip_text_parse(client_ip, a) != AF_INET) return; /* IPv6は非対応(仕様通り) */
    uint32_t ip = (uint32_t)a[0] << 24 | (uint32_t)a[1] << 16 | (uint32_t)a[2] << 8 | a[3];

    /* 最長一致 (同じ長さなら先に定義された方)。prefix[] は読込時にマスク済み。 */
    int best = -1;
    int best_bits = -1;
    for (int li = 0; li < location_count; li++) {
        const tinydns_location_entry_t *loc = &locations[li];
        int bits = loc->prefix_bits > 32 ? 32 : loc->prefix_bits;
        if (bits <= best_bits) continue;
        uint32_t mask = bits == 0 ? 0 : (0xFFFFFFFFu << (32 - bits));
        uint32_t net = ((uint32_t)loc->prefix[0] << 24) | ((uint32_t)loc->prefix[1] << 16) |
                       ((uint32_t)loc->prefix[2] << 8) | (uint32_t)loc->prefix[3];
        if ((ip & mask) == (net & mask)) {
            best = li;
            best_bits = bits;
        }
    }
    if (best >= 0) {
        out_loc[0] = locations[best].code[0];
        out_loc[1] = locations[best].code[1];
    }
}

/* B8t-1: what a client sees of a zone: its tinydns location, the BIND location tag, the ECS tag (only for a trusted resolver's
 * ECS) and the time. *zone_scope is the ECS SCOPE the zone's tag definitions need (RFC 7871 §7.2.1). The one place for the query
 * path, the REFUSED check and AXFR, so that all decide from the same view. */
void zone_client_view(const zone_image_t *img, const server_config_t *cfg, const zone_config_t *zcfg, const char *client_ip,
                      bool ecs_trusted, const uint8_t *ecs_addr, uint16_t ecs_family, zone_image_view_t *v,
                      uint8_t *zone_scope) {
    v->now = (img->flags & ZONE_IMAGE_F_TINYDNS) ? time(NULL) : 0;
    v->loc[0] = 0;
    v->loc[1] = 0;
    tinydns_resolve_client_location(img, client_ip, v->loc);
    v->loc_tag = resolve_bind_location_tag(img, cfg, zcfg, client_ip);
    v->ecs_tag = NULL;
    if (zone_scope) *zone_scope = 0;
    if (ecs_trusted && ecs_addr)
        v->ecs_tag = resolve_ecs_subnet_tag(img, cfg, zcfg, ecs_addr, ecs_family, zone_scope);
}
