#ifndef DNS_RRL_H
#define DNS_RRL_H

#include <stdint.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <sys/types.h>
#include <sys/socket.h>
#include "dns_config_parser.h"

typedef enum {
  RRL_RESP_NOERROR,
  RRL_RESP_NODATA,
  RRL_RESP_NXDOMAIN,
  RRL_RESP_ERROR,
  RRL_RESP_REFERRAL, /* D-05: 委任 (referrals-per-second) */
  RRL_RESP_ALL       /* D-05: all-per-second のバケット (クライアントだけで数える) */
} rrl_response_class_t;

/* D-05: BIND (lib/dns/rrl.c make_key()) と同じ単位で数えるためのキー。
 * クライアントは ipv4-prefix-length / ipv6-prefix-length でまとめる。 */
typedef struct {
  rrl_response_class_t cls;
  /* 指す先は呼び出し側のもの。rrl_check_key() / rrl_key_exhausted() が返るまで有効ならよい (キーは保持しない) */
  const char *name;  /* NOERROR / NODATA: QNAME (答えが DNAME で始まる NOERROR は DNAME の所有者)、NXDOMAIN: ゾーン名、referral: 委任点、エラー: NULL */
  bool wildcard;     /* name はゾーン名で、"*.<ゾーン>" のバケットに数える */
  uint16_t qtype;    /* NOERROR だけがキーに含める */
  uint16_t qclass;   /* NOERROR / NODATA / referral がキーに含める */
  uint64_t scope;    /* rrl_view_scope() of the client's view: every view counts apart (0: no view statement, or no view matched) */
  bool plugin;       /* an answer of a program zone: an error can be slipped (elsewhere, as in BIND, an error is dropped) */
  bool only_all;     /* the rate of its class does not hold for it (a valid server cookie), all-per-second does */
} rrl_key_t;

extern _Atomic uint64_t g_rrl_dropped_total;
extern _Atomic uint64_t g_rrl_slip_total;

void rrl_init(void);
void rrl_shutdown(void);
rrl_response_class_t get_rrl_class(const uint8_t *res_buf, size_t res_len);
/* 応答からキーを作る。zone は応答を作ったゾーンの名前 (無ければ NULL)、wildcard は答えが
 * ワイルドカードから作られたか (答えの最初の RR)。namebuf (DNS_NAME_TEXT_SIZE) は委任点、DNAME の所有者の名前の置き場。 */
void rrl_make_key(rrl_key_t *key, const uint8_t *res, size_t res_len, const char *qname,
                  uint16_t qtype, uint16_t qclass, const char *zone, bool wildcard,
                  char *namebuf, size_t namebuf_cap);
bool rrl_check_key(const void *client_addr, const rrl_key_t *key, const rate_limit_config_t *cfg, bool *out_slip);
/* the same; *out_all: it is all-per-second that limits it */
bool rrl_check_key_ex(const void *client_addr, const rrl_key_t *key, const rate_limit_config_t *cfg, bool *out_slip, bool *out_all);
/* キーのバケット (または all-per-second のバケット) の残高が尽きているか (program ゾーンの early-drop)。 */
bool rrl_key_exhausted(const void *client_addr, const rrl_key_t *key, const rate_limit_config_t *cfg);
/* 名前を含まないキー (クライアント + 応答の種類) で数える版 */
bool rrl_check(const void *client_addr, rrl_response_class_t cls, const rate_limit_config_t *cfg, bool *out_slip);
bool rrl_is_client_exhausted(const void *client_addr, const rate_limit_config_t *cfg);

#endif /* DNS_RRL_H */
