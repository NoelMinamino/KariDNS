#define OPENSSL_SUPPRESS_DEPRECATED 1
#include "dns_rrl.h"
#include "dns_server_internal.h"
#include "dns_utils.h"
#include "dns_said_once.h"
#include "dns_siphash.h"
#include "dns_tsig_acl.h"
#include "dns_spin.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dns_log.h"
#include <time.h>
#include <pthread.h>
#include <stdatomic.h>

#define RRL_TABLE_SIZE 131072 /* 固定長 (BIND の max-table-size の既定 100000 相当)。D-05 */

/* 1 バケット = 1 つのキー (クライアントのプレフィックス + 応答の種類 + 名前 ...) のトークン。
 * key_hash は空きの判定でロックの外から読むので atomic、残りはロックの中だけで触る。 */
typedef struct {
  _Atomic bool lock;      /* dns_spin.h */
  _Atomic uint64_t key_hash;
  int64_t last_refill_ms; /* 残高を数え終えた時刻 (端数の時間を持ち越すので、最後に使った時刻より前のことがある) */
  int64_t last_used_ms;   /* 最後に応答を数えた時刻: 窓の失効と、追い出す枠の選択 (LRU) */
  int32_t tokens;
  uint32_t slip_counter;
} rrl_bucket_t;

static rrl_bucket_t g_rrl_table[RRL_TABLE_SIZE];

_Atomic uint64_t g_rrl_dropped_total = 0;
_Atomic uint64_t g_rrl_slip_total = 0;

static uint64_t g_rrl_hash_key[2];

void rrl_init(void) {
  arc4random_buf(g_rrl_hash_key, sizeof(g_rrl_hash_key));
}

void rrl_shutdown(void) {
}

rrl_response_class_t get_rrl_class(const uint8_t *res_buf, size_t res_len) {
  if (res_len < DNS_HEADER_SIZE) return RRL_RESP_ERROR;
  uint8_t rcode = res_buf[3] & 0x0F;
  uint16_t ancount = (res_buf[6] << 8) | res_buf[7];
  uint16_t nscount = (res_buf[8] << 8) | res_buf[9];
  /* An Answer section: BIND asks the limiter once, at the first RRset of the answer (lib/ns/query.c query_checkrrl()), before it follows a CNAME or DNAME.  So how the chain ends does not count: at a name that
   * does not exist (NXDOMAIN), in a loop (SERVFAIL) or with a name that is too long (YXDOMAIN) */
  if (ancount > 0 && (rcode == 0 || rcode == 2 || rcode == 3 || rcode == 6)) return RRL_RESP_NOERROR;
  if (rcode == 3) return RRL_RESP_NXDOMAIN;
  if (rcode == 0) {
    /* AA=0 で権威部がある応答は委任 (referral)。BIND の DNS_R_DELEGATION と同じ扱い */
    if (!(res_buf[2] & 0x04) && nscount > 0) return RRL_RESP_REFERRAL;
    return RRL_RESP_NODATA;
  }
  return RRL_RESP_ERROR;
}

/* 応答の権威部の最初の RR の所有者名 (委任点) を取り出す。 */
static bool rrl_referral_name(const uint8_t *res, size_t res_len, char *out, size_t cap) {
  uint16_t qdcount = (res[4] << 8) | res[5];
  uint16_t ancount = (res[6] << 8) | res[7];
  size_t off = DNS_HEADER_SIZE;
  for (uint16_t i = 0; i < qdcount; i++) {
    size_t next;
    if (skip_wire_name(res, res_len, off, &next) != 0 || next + 4 > res_len) return false;
    off = next + 4;
  }
  for (uint16_t i = 0; i < ancount; i++) {
    size_t next;
    if (skip_wire_name(res, res_len, off, &next) != 0 || next + 10 > res_len) return false;
    uint16_t rdlen = (res[next + 8] << 8) | res[next + 9];
    off = next + 10 + rdlen;
    if (off > res_len) return false;
  }
  size_t next;
  int len = expand_wire_name_to_buffer(res, res_len, off, &next, out, cap); /* NUL を含む長さ */
  if (len <= 0) return false;
  if (len > 2 && out[len - 2] == '.') out[len - 2] = '\0'; /* 末尾の '.' は QNAME やゾーン名と同じく付けない */
  return true;
}

/* The Answer section begins with a DNAME: its owner (as in BIND, whose query_checkrrl() counts for the name that was found, the owner of the DNAME).  Any number of names below it get an answer, so
 * they share one account.  Read from the response, so that an answer of the response cache counts alike.  An answer that begins with anything else costs the steps over two names (the second
 * is a pointer, RFC 1035 §4.1.4). */
static bool rrl_dname_owner(const uint8_t *res, size_t res_len, char *out, size_t cap) {
  size_t owner, next;
  if (res[4] != 0 || res[5] != 1 || skip_wire_name(res, res_len, DNS_HEADER_SIZE, &owner) != 0) return false;
  owner += 4;
  if (skip_wire_name(res, res_len, owner, &next) != 0 || next + 10 > res_len || res[next] != 0 || res[next + 1] != 39) return false;
  return expand_wire_name_to_buffer(res, res_len, owner, &next, out, cap) > 0;     /* (rrl_key_hash() leaves the last dot out) */
}

void rrl_make_key(rrl_key_t *key, const uint8_t *res, size_t res_len, const char *qname,
                  uint16_t qtype, uint16_t qclass, const char *zone, bool wildcard,
                  char *namebuf, size_t namebuf_cap) {
  memset(key, 0, sizeof(*key));
  key->cls = get_rrl_class(res, res_len);
  key->qtype = qtype;
  key->qclass = qclass;
  switch (key->cls) {
  case RRL_RESP_NOERROR:
    if (namebuf && rrl_dname_owner(res, res_len, namebuf, namebuf_cap)) {
      key->name = namebuf;
      break;
    }
    /* fall through */
  case RRL_RESP_NODATA:
    /* ワイルドカードから作った応答は "*.<ゾーン>" の1つのバケットにまとめる (BIND make_key()) */
    if (wildcard && zone) {
      key->name = zone;
      key->wildcard = true;
    } else {
      key->name = qname;
    }
    break;
  case RRL_RESP_NXDOMAIN:
    /* NXDOMAIN はゾーン名 (BIND は db の origin) で数える: ランダムなサブドメインも1つに入る */
    key->name = zone ? zone : qname;
    break;
  case RRL_RESP_REFERRAL:
    key->name = (namebuf && rrl_referral_name(res, res_len, namebuf, namebuf_cap)) ? namebuf : qname;
    break;
  default:
    key->name = NULL; /* エラーはクライアントのプレフィックスだけで数える */
    break;
  }
}

static uint32_t rrl_rate(const rate_limit_config_t *cfg, rrl_response_class_t cls) {
  switch (cls) {
  case RRL_RESP_NOERROR:  return cfg->responses_per_second;
  case RRL_RESP_NODATA:   return cfg->nodata_per_second;
  case RRL_RESP_NXDOMAIN: return cfg->nxdomains_per_second;
  case RRL_RESP_REFERRAL: return cfg->referrals_per_second;
  case RRL_RESP_ALL:      return cfg->all_per_second;
  default:                return cfg->errors_per_second;
  }
}

/* exempt-clients: the first element of the list that matches the client's address decides.  No key is given, as in BIND (lib/dns/rrl.c dns_rrl() calls
 * dns_acl_match() without a signer). */
static bool rrl_is_exempt(const struct sockaddr *client_addr, const rate_limit_config_t *cfg) {
  if (!cfg->exempt_clients) return false;
  aml_subject_t s;
  aml_subject_from_sockaddr(&s, client_addr, NULL);
  return aml_allows(cfg->exempt_clients, &s);
}

/* キーのハッシュ。対象は BIND の make_key() と同じ:
 *   クライアント: ipv4-prefix-length / ipv6-prefix-length でまとめたアドレス
 *   NOERROR: 名前 (答えが DNAME で始まるならその所有者) + QTYPE + QCLASS、NODATA / referral: 名前 + QCLASS、NXDOMAIN: ゾーン名、
 *   エラーと all-per-second: クライアントだけ
 * どれも view ごとに別に数える (key->scope。BIND は view ごとに表を持つ)。
 * 名前は大文字小文字を区別しない。0 は空きバケットの印なので使わない。 */
static uint64_t rrl_key_hash(const struct sockaddr *client_addr, const rrl_key_t *key,
                             const rate_limit_config_t *cfg) {
  uint8_t buf[2 + 16 + 4 + 2 + DNS_NAME_TEXT_SIZE];
  size_t n = 0;
  buf[n++] = (uint8_t)key->cls;
  buf[n++] = (uint8_t)client_addr->sa_family;
  const uint8_t *addr;
  size_t addr_len;
  unsigned plen;
  if (client_addr->sa_family == AF_INET6) {
    addr = (const uint8_t *)&((const struct sockaddr_in6 *)client_addr)->sin6_addr;
    addr_len = 16;
    plen = cfg->ipv6_prefix_length_set ? cfg->ipv6_prefix_length : 56;
  } else {
    addr = (const uint8_t *)&((const struct sockaddr_in *)client_addr)->sin_addr;
    addr_len = 4;
    plen = cfg->ipv4_prefix_length_set ? cfg->ipv4_prefix_length : 24;
  }
  for (size_t i = 0; i < addr_len; i++) {
    unsigned bits = plen > i * 8 ? plen - (unsigned)i * 8 : 0;
    uint8_t mask = bits >= 8 ? 0xFF : (uint8_t)(0xFF << (8 - bits));
    buf[n++] = addr[i] & mask;
  }
  if (key->cls == RRL_RESP_NOERROR) {
    buf[n++] = (uint8_t)(key->qtype >> 8);
    buf[n++] = (uint8_t)key->qtype;
  }
  if (key->cls == RRL_RESP_NOERROR || key->cls == RRL_RESP_NODATA || key->cls == RRL_RESP_REFERRAL) {
    buf[n++] = (uint8_t)(key->qclass >> 8);
    buf[n++] = (uint8_t)key->qclass;
  }
  if (key->name && key->cls != RRL_RESP_ERROR && key->cls != RRL_RESP_ALL) {
    if (key->wildcard) {
      buf[n++] = '*';
      buf[n++] = '.';
    }
    size_t name_len = strlen(key->name);
    if (name_len > 1 && key->name[name_len - 1] == '.' &&
        !dns_char_is_escaped(key->name, name_len - 1))
      name_len--; /* "a.example." と "a.example" は同じ名前 */
    if (key->wildcard && name_len == 1 && key->name[0] == '.')
      name_len = 0; /* the wildcard of the root zone is "*.", not "*.." (as the query engine's wildcard_at()) */
    for (size_t i = 0; i < name_len && n < sizeof(buf); i++) {
      char c = key->name[i];
      buf[n++] = (uint8_t)((c >= 'A' && c <= 'Z') ? (c | 0x20) : c);
    }
  }
  uint64_t h = dns_siphash24(buf, n, g_rrl_hash_key) ^ key->scope;   /* the client's view counts apart (rrl_view_scope()) */
  return h ? h : 1;
}

#define RRL_PROBE_WAYS 4

static void rrl_lock(rrl_bucket_t *b) { spin_lock(&b->lock); }   /* (a worker preempted inside it no longer has the others spin for its time slice: dns_spin.h) */

static void rrl_unlock(rrl_bucket_t *b) {
  spin_unlock(&b->lock);
}

/* BIND 9 (lib/dns/rrl.c debit_rrl_entry()) の残高の数え方。残高は経過時間 1 秒ごとに rate 増え、上限は
 * rate (1 秒分の応答)。新しいキーと、window より長く使われなかったキーは rate から始まる。応答 1 つごとに
 * 1 減らし (制限した応答も数える)、下限は -window*rate: 送り続けるクライアントは、最長 window 秒
 * 黙るまで制限されたまま。*out_ms は残高を数え終えた時刻 (端数の時間は次に持ち越す)。 */
static int64_t rrl_balance(const rrl_bucket_t *b, uint32_t rate, uint32_t window_sec, int64_t now_ms,
                           int64_t *out_ms, bool *out_full) {
  int64_t elapsed_ms = now_ms - b->last_refill_ms;
  *out_full = false;
  *out_ms = b->last_refill_ms;
  if (elapsed_ms > (int64_t)window_sec * 1000) {
    *out_ms = now_ms;
    *out_full = true;
    return rate;
  }
  int64_t t = b->tokens;
  if (elapsed_ms > 0) {
    int64_t add = elapsed_ms * (int64_t)rate / 1000;
    t += add;
    if (t >= (int64_t)rate) {
      *out_ms = now_ms;
      *out_full = true;
      return rate;
    }
    *out_ms = b->last_refill_ms + add * 1000 / (int64_t)rate;
  }
  return t;
}

/* キーのバケットから応答 1 つ分を引く。戻り値: 1 = 許可、0 = 制限 (*out_slip は slip の番か)。
 * 候補の RRL_PROBE_WAYS 個がすべて他のキーで使用中なら、いちばん長く使われていないものを取る
 * (BIND は LRU の末尾を使い回す。制限を外す fail-open にはしない)。 */
#ifdef KARIDNS_UNIT_TEST
int rrl_debit(uint64_t hash, uint32_t rate, uint32_t window_sec, uint32_t slip, int64_t now_ms, bool *out_slip);
#else
static
#endif
int rrl_debit(uint64_t hash, uint32_t rate, uint32_t window_sec, uint32_t slip,
                     int64_t now_ms, bool *out_slip) {
  *out_slip = false;
  rrl_bucket_t *selected = NULL;
  size_t base_idx = hash & (RRL_TABLE_SIZE - 1);

  // 1st Pass: Look for exact hash match
  for (int probe = 0; probe < RRL_PROBE_WAYS; probe++) {
    rrl_bucket_t *b = &g_rrl_table[(base_idx + (size_t)probe) & (RRL_TABLE_SIZE - 1)];
    rrl_lock(b);
    if (atomic_load_explicit(&b->key_hash, memory_order_relaxed) == hash) {
      selected = b;
      break;
    }
    rrl_unlock(b);
  }
  // 2nd Pass: an empty or expired bucket, else the one used least recently
  if (!selected) {
    rrl_bucket_t *oldest = NULL;
    int64_t oldest_ms = 0;
    for (int probe = 0; probe < RRL_PROBE_WAYS; probe++) {
      rrl_bucket_t *b = &g_rrl_table[(base_idx + (size_t)probe) & (RRL_TABLE_SIZE - 1)];
      rrl_lock(b);
      /* a thread that missed in the 1st pass can find the key here: another thread made its bucket in between; taking a second
       * (empty) bucket for the same key would give the client a second budget */
      if (atomic_load_explicit(&b->key_hash, memory_order_relaxed) == hash ||
          atomic_load_explicit(&b->key_hash, memory_order_relaxed) == 0 ||
          now_ms - b->last_used_ms > (int64_t)window_sec * 1000) {
        selected = b;
        break;
      }
      if (!oldest || b->last_used_ms < oldest_ms) {
        oldest = b;
        oldest_ms = b->last_used_ms;
      }
      rrl_unlock(b);
    }
    if (!selected) {
      selected = oldest;
      rrl_lock(selected);
    }
  }

  rrl_bucket_t *b = selected;
  int64_t min = -(int64_t)window_sec * rate;
  if (min < INT32_MIN) min = INT32_MIN;
  int64_t t;
  if (atomic_load_explicit(&b->key_hash, memory_order_relaxed) != hash) {
    atomic_store_explicit(&b->key_hash, hash, memory_order_relaxed);
    b->last_refill_ms = now_ms;
    b->slip_counter = 0;
    t = rate;
  } else {
    bool full;
    t = rrl_balance(b, rate, window_sec, now_ms, &b->last_refill_ms, &full);
    if (full) b->slip_counter = 0;
  }

  int allow = 0;
  if (--t >= 0) {
    allow = 1;
  } else {
    if (t < min) t = min;
    b->slip_counter++;
    if (slip > 0 && (b->slip_counter % slip) == 0) *out_slip = true;
  }
  b->tokens = (int32_t)(t > INT32_MAX ? INT32_MAX : t);
  b->last_used_ms = now_ms;
  rrl_unlock(b);
  return allow;
}

static uint32_t rrl_window(const rate_limit_config_t *cfg) {
  uint32_t window_sec = (cfg->window_seconds > 0) ? (uint32_t)cfg->window_seconds : 15;
  return window_sec > 3600 ? 3600 : window_sec;
}


bool rrl_check_key(const void *client_addr_ptr, const rrl_key_t *key, const rate_limit_config_t *cfg,
                   bool *out_slip) {
  bool all;
  return rrl_check_key_ex(client_addr_ptr, key, cfg, out_slip, &all);
}

bool rrl_check_key_ex(const void *client_addr_ptr, const rrl_key_t *key, const rate_limit_config_t *cfg,
                      bool *out_slip, bool *out_all) {
  *out_slip = *out_all = false;
  if (!cfg || !cfg->configured || !key) return true;
  const struct sockaddr *client_addr = (const struct sockaddr *)client_addr_ptr;
  if (!client_addr || (client_addr->sa_family != AF_INET && client_addr->sa_family != AF_INET6)) return true;

  uint32_t rate = key->only_all ? 0 : rrl_rate(cfg, key->cls);
  if (rate == 0 && cfg->all_per_second == 0) return true; // 0 means no limit
  if (rrl_is_exempt(client_addr, cfg)) return true;

  int64_t now_ms = dns_mono_ms();
  uint32_t window_sec = rrl_window(cfg);
  bool allow = true;
  if (rate > 0) {
    bool slip = false;
    if (rrl_debit(rrl_key_hash(client_addr, key, cfg), rate, window_sec, cfg->slip, now_ms, &slip) == 0) {
      allow = false;
      *out_slip = slip;
    }
  }
  if (cfg->all_per_second > 0) {
    /* all-per-second: 名前を問わずクライアント (プレフィックス) ごとの全応答。両方の制限に
     * かかったら all-per-second の結果を使う (BIND dns_rrl())。 */
    rrl_key_t all = { .cls = RRL_RESP_ALL, .scope = key->scope };
    bool slip = false;
    if (rrl_debit(rrl_key_hash(client_addr, &all, cfg), cfg->all_per_second, window_sec, cfg->slip,
                  now_ms, &slip) == 0) {
      allow = false;
      *out_slip = slip;
      *out_all = true;
    }
  }
  if (key->cls == RRL_RESP_ERROR && !key->plugin) *out_slip = false;      /* BIND ns_client_error(): "Some error responses cannot be 'slipped', so don't try to slip any error responses" */

  if (cfg->log_only && !allow) {
    /* BIND logs once per limit episode, not once per response: at most one line a second here
     * (log-only mode only; the line carries the number of lines left out) */
    static _Atomic int64_t last_log_ms;
    static _Atomic uint64_t suppressed = 0;
    if (dns_said_once_per(&last_log_ms, now_ms, 1000)) {
      char ip_str[IP_TEXT_SIZE];                 /* (made for the line only, not for each response held back) */
      (void)client_ip_text(client_addr, ip_str);
      uint64_t skipped = atomic_exchange_explicit(&suppressed, 0, memory_order_relaxed);
      syslog(LOG_INFO, "[RRL] would rate-limit %s (log-only, %llu more since the last line)", ip_str,
             (unsigned long long)skipped);
    } else {
      atomic_fetch_add_explicit(&suppressed, 1, memory_order_relaxed);
    }
    *out_slip = false;
    return true; // allow anyway; nothing was dropped or slipped, so nothing is counted
  }

  if (!allow && !*out_slip) {
    atomic_fetch_add_explicit(&g_rrl_dropped_total, 1, memory_order_relaxed);
  } else if (!allow && *out_slip) {
    atomic_fetch_add_explicit(&g_rrl_slip_total, 1, memory_order_relaxed);
  }
  /* 0.7 M3, debug 3: one line per limited response (the worker's ring and the category's rate limit carry it; nothing for a response that passes) */
  if (!allow && logev_wanted(LOGC_RATE_LIMIT, 3)) {
    char ip_str[IP_TEXT_SIZE];
    if (client_ip_text(client_addr, ip_str) == 0) snprintf(ip_str, sizeof(ip_str), "?");
    logev_post(LOGC_RATE_LIMIT, 3, ip_str, 0, "[RRL] response class %d: %s (%s, window %u s)", (int)key->cls, *out_slip ? "slipped" : "dropped",
               rate > 0 && cfg->all_per_second > 0 ? "responses-per-second or all-per-second" : rate > 0 ? "the rate of its class" : "all-per-second", window_sec);
  }

  return allow;
}

bool rrl_check(const void *client_addr_ptr, rrl_response_class_t cls, const rate_limit_config_t *cfg, bool *out_slip) {
  rrl_key_t key = { .cls = cls };
  return rrl_check_key(client_addr_ptr, &key, cfg, out_slip);
}

/* キーのバケットに応答 1 つ分の残高が無いか (early-drop 用)。残高は rrl_debit と同じく経過時間で数える:
 * 捨てたクエリは引かないので、ここで補充を見ないと一度尽きたキーは捨てられ続ける。 */
static bool rrl_bucket_empty(uint64_t hash, uint32_t rate, uint32_t window_sec, int64_t now_ms) {
  size_t base_idx = hash & (RRL_TABLE_SIZE - 1);
  for (int probe = 0; probe < RRL_PROBE_WAYS; probe++) {
    rrl_bucket_t *b = &g_rrl_table[(base_idx + (size_t)probe) & (RRL_TABLE_SIZE - 1)];
    if (atomic_load_explicit(&b->key_hash, memory_order_relaxed) != hash) continue;
    rrl_lock(b);
    bool empty = false;
    if (atomic_load_explicit(&b->key_hash, memory_order_relaxed) == hash) {
      int64_t ms;
      bool full;
      empty = rrl_balance(b, rate, window_sec, now_ms, &ms, &full) <= 0;
    }
    rrl_unlock(b);
    if (empty) return true;
  }
  return false;
}

bool rrl_key_exhausted(const void *client_addr_ptr, const rrl_key_t *key, const rate_limit_config_t *cfg) {
  if (!cfg || !cfg->configured || !key) return false;
  const struct sockaddr *client_addr = (const struct sockaddr *)client_addr_ptr;
  if (!client_addr || (client_addr->sa_family != AF_INET && client_addr->sa_family != AF_INET6)) return false;
  uint32_t rate = rrl_rate(cfg, key->cls);
  if (rate == 0 && cfg->all_per_second == 0) return false;
  if (rrl_is_exempt(client_addr, cfg)) return false;
  int64_t now_ms = dns_mono_ms();
  uint32_t window_sec = rrl_window(cfg);
  if (rate > 0 && rrl_bucket_empty(rrl_key_hash(client_addr, key, cfg), rate, window_sec, now_ms)) return true;
  if (cfg->all_per_second > 0) {
    rrl_key_t all = { .cls = RRL_RESP_ALL, .scope = key->scope };
    if (rrl_bucket_empty(rrl_key_hash(client_addr, &all, cfg), cfg->all_per_second, window_sec, now_ms)) return true;
  }
  return false;
}

bool rrl_is_client_exhausted(const void *client_addr_ptr, const rate_limit_config_t *cfg) {
  rrl_key_t key = { .cls = RRL_RESP_NOERROR };
  return rrl_key_exhausted(client_addr_ptr, &key, cfg);
}
