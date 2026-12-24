#ifndef DNS_EDNS_RESP_H
#define DNS_EDNS_RESP_H

/* Server-side EDNS / error-response builders (moved out of dns_wire.c in 0.8 R3: they read struct server_config_s, so they belong to the server layer, not to the
 * portable library that dag links).  The request-side types and checks (edns_info_t, dns_qsection_t, edns_req_err_t, edns_request_option_check() ...) stay in dns_wire.h. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "dns_wire.h"
#include "dns_config_parser.h"
#include "dns_tsig_acl.h"

void assemble_edns_opt(uint8_t *res, size_t max_res_len,
                       uint16_t *offset_inout, uint16_t *arcount_inout,
                       edns_info_t *edns, uint8_t rcode_ext, bool is_tcp,
                       struct server_config_s *cfg);
// assemble_edns_opt() が書く OPT RR のうち、EDE を除いた部分のバイト数の上限。
// 応答本文を組み立てる前に差し引いておくと、切り詰め (TC=1) 応答にも OPT が必ず入る
// (EDE は解決中に増えるので含めない。入りきらない場合は assemble_edns_opt() が EDE を省く)。
size_t edns_opt_reserve_len(const edns_info_t *edns, bool is_tcp, const struct server_config_s *cfg);
// エラー応答の共通ビルダー。ヘッダは dns_init_response_header() (AA=0)、本文は要求の質問セクションを
// qd_keep 個だけ写し、それ以外 (回答・権威・追加、UPDATE の各セクション) は返さない。質問を区切れない、
// または入らないときは QDCOUNT=0。edns が OPT 付きの要求なら OPT (EDE を含む) を付ける (RFC 6891 §6.1.1、
// §7)。MQTYPE と EXPIRE は応答データに関するオプションなので付けない。edns=NULL なら OPT なし。質問セクションが
// 不正な要求への FORMERR も OPT なし (BIND と同じ。dns_question_section_ok())。
// 戻り値は応答の長さ (要求がヘッダより短い、または max_res_len < 12 なら 0)。
int dns_build_error_response(const uint8_t *req, size_t req_len, uint8_t *res, size_t max_res_len,
                             uint8_t rcode, uint8_t ext_rcode, uint16_t qd_keep,
                             edns_info_t *edns, bool is_tcp, struct server_config_s *cfg);
/* dns_build_error_response() with the walk of the request's question section already made (qs; NULL: walked here) */
int dns_build_error_response_qs(const dns_qsection_t *qs, const uint8_t *req, size_t req_len, uint8_t *res, size_t max_res_len,
                                uint8_t rcode, uint8_t ext_rcode, uint16_t qd_keep,
                                edns_info_t *edns, bool is_tcp, struct server_config_s *cfg);
/* parse_rc is what parse_edns_opt() returned for the request.  Also drops the options the configuration turns off (a malformed ECS without ecs-enable,
 * MQTYPE without rfc10029-mqtype: the option of a feature this server does not implement is ignored, RFC 6891 §6.1.2). */
edns_req_err_t edns_request_opt_check(const struct server_config_s *cfg, int parse_rc, edns_info_t *edns);
// その要求への BADVERS 応答 (OPT VERSION 0、質問を qd_keep 個写す)。クエリ経路と AXFR/IXFR の受付で共有する。
// qs: the walk of the question section already made (NULL: walked here)
int dns_build_badvers_response_qs(const dns_qsection_t *qs, const uint8_t *req, size_t req_len, uint8_t *res, size_t max_res_len,
                                  uint16_t qd_keep, edns_info_t *edns, bool is_tcp, struct server_config_s *cfg);


/* 0.8 A3: how the answer that this thread makes next leaves (DNS over TLS, or not: UDP and plain TCP, the state when nothing is said).  tls: edns-tcp-keepalive tells
 * tls-idle-timeout.  pad: the request had the Padding option, so the answer MUST be padded (RFC 7830 4).  Set around one request, and cleared after it. */
void edns_resp_transport(bool tls, bool pad);
bool edns_resp_is_tls(void);
/* RFC 8467 4.1: the answer res[0 .. len) gets a Padding option at the end of its OPT, so that it has a multiple of 468 octets with the TSIG RR (tsig_len octets, 0: none) that
 * is still to come, or `limit` octets when the next multiple does not fit.  Not for a request without the option, and never outside TLS (RFC 7830 6).  Returns the new
 * length; len when nothing is to do.  No allocation. */
#define EDNS_PAD_BLOCK 468
size_t edns_resp_pad(uint8_t *res, size_t len, size_t limit, size_t tsig_len);
/* The same for the TSIG RR that tsig_finish_response(res, ..., limit, t) appends next (it stays the last RR, RFC 8945 5.1) */
size_t edns_resp_pad_signed(uint8_t *res, size_t len, size_t limit, const tsig_request_t *t);

#endif /* DNS_EDNS_RESP_H */
