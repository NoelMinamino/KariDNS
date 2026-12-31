#include "dns_edns_resp.h"
#include "dns_wire.h"

#include <string.h>

static _Thread_local bool t_resp_tls, t_resp_pad;

void edns_resp_transport(bool tls, bool pad) {
    t_resp_tls = tls;
    t_resp_pad = tls && pad;
}

bool edns_resp_is_tls(void) { return t_resp_tls; }

/* Where the RDLENGTH of the OPT is when the OPT is the last RR of the message (assemble_edns_opt() puts it there), else 0 */
static size_t last_opt_rdlen(const uint8_t *res, size_t len) {
    size_t off = DNS_HEADER_SIZE;
    const unsigned qd = (unsigned)(res[4] << 8 | res[5]);
    const unsigned rr = (unsigned)(res[6] << 8 | res[7]) + (unsigned)(res[8] << 8 | res[9]) + (unsigned)(res[10] << 8 | res[11]);
    if ((res[10] | res[11]) == 0) return 0;
    for (unsigned i = 0; i < qd; i++) {
        if (skip_wire_name(res, len, off, &off) != 0 || len - off < 4) return 0;
        off += 4;
    }
    for (unsigned i = 0; i < rr; i++) {
        const size_t name = off;
        if (skip_wire_name(res, len, off, &off) != 0 || len - off < 10) return 0;
        const size_t rdlen = (size_t)(res[off + 8] << 8 | res[off + 9]);
        const bool opt = off == name + 1 && res[off] == 0 && res[off + 1] == 41;
        off += 10;
        if (rdlen > len - off) return 0;
        if (i + 1 == rr) return opt && off + rdlen == len ? off - 2 : 0;
        off += rdlen;
    }
    return 0;
}

size_t edns_resp_pad(uint8_t *res, size_t len, size_t limit, size_t tsig_len) {
    if (__builtin_expect(!t_resp_pad, 1) || len < DNS_HEADER_SIZE) return len;
    if (limit > UINT16_MAX) limit = UINT16_MAX;
    const size_t least = len + 4 + tsig_len;              /* an option is 4 octets at least (RFC 7830 3) */
    if (least > limit) return len;
    size_t total = (least + EDNS_PAD_BLOCK - 1) / EDNS_PAD_BLOCK * EDNS_PAD_BLOCK;
    if (total > limit) total = limit;
    const size_t at = last_opt_rdlen(res, len);
    const size_t pad = total - least;
    if (at == 0) return len;
    const size_t rdlen = (size_t)(res[at] << 8 | res[at + 1]) + 4 + pad;
    if (rdlen > UINT16_MAX) return len;
    res[at] = (uint8_t)(rdlen >> 8);
    res[at + 1] = (uint8_t)rdlen;
    res[len] = 0;
    res[len + 1] = 12;                                    /* the last option (RFC 8467 3) */
    res[len + 2] = (uint8_t)(pad >> 8);
    res[len + 3] = (uint8_t)pad;
    memset(res + len + 4, 0, pad);                        /* RFC 7830 3: 0x00 */
    return len + 4 + pad;
}

size_t edns_resp_pad_signed(uint8_t *res, size_t len, size_t limit, const tsig_request_t *t) {
    if (__builtin_expect(!t_resp_pad, 1)) return len;
    /* tsig_sign_packet_ex() wants room for the largest MAC there is */
    const size_t size = tsig_response_wire_size(t), slack = tsig_response_reserve(t) - size;
    return limit > slack ? edns_resp_pad(res, len, limit - slack, size) : len;
}

size_t edns_opt_reserve_len(const edns_info_t *edns, bool is_tcp, const struct server_config_s *cfg) {
    if (!edns) return 11;
    size_t rdlen = 0;
    if (edns->has_cookie) rdlen += 4 + 8 + 32;  /* server cookie は最大 32 バイト */
    if (edns->has_mqtype_query) rdlen += 4 + (size_t)edns->mqtype_count * 2;
    if (edns->has_nsid_query && cfg && cfg->nsid_string) rdlen += 4 + strlen(cfg->nsid_string);
    if (is_tcp && edns->has_keepalive_query && cfg && (cfg->tcp_connection_reuse || t_resp_tls)) rdlen += 4 + 2;
    if (edns->has_karidns_ext) rdlen += 4 + 5;
    if (edns->has_expire_query || edns->send_expire) rdlen += 4 + 4;  /* RFC 7314 */
    if (edns->has_ecs && (!cfg || cfg->ecs_enable)) rdlen += 4 + 4 + 16; /* SCOPE は解決中に決まる */
    return 11 + rdlen;
}

int dns_build_error_response(const uint8_t *req, size_t req_len, uint8_t *res, size_t max_res_len,
                             uint8_t rcode, uint8_t ext_rcode, uint16_t qd_keep,
                             edns_info_t *edns, bool is_tcp, struct server_config_s *cfg) {
    return dns_build_error_response_qs(NULL, req, req_len, res, max_res_len, rcode, ext_rcode, qd_keep, edns, is_tcp, cfg);
}

int dns_build_error_response_qs(const dns_qsection_t *qs, const uint8_t *req, size_t req_len, uint8_t *res, size_t max_res_len,
                                uint8_t rcode, uint8_t ext_rcode, uint16_t qd_keep,
                                edns_info_t *edns, bool is_tcp, struct server_config_s *cfg) {
    if (req_len < DNS_HEADER_SIZE || max_res_len < DNS_HEADER_SIZE) return 0;
    /* a FORMERR for a request whose question section is bad has no OPT (and so no EDE), as BIND's: its parse stops before the OPT (dns_question_section_ok()) */
    if (rcode == 1 && ext_rcode == 0 && !(qs ? qs->ok : dns_question_section_ok(req, req_len))) edns = NULL;
    dns_init_response_header(res, req, rcode, false);
    size_t q_end = DNS_HEADER_SIZE;
    /* the questions to echo were walked already (qs: n_read questions end at read_end): no walk again */
    const bool known = qs && qd_keep == qs->n_read;
    if (known) q_end = qs->read_end;
    for (uint16_t i = 0; !known && i < qd_keep; i++) {
        size_t next;
        if (skip_wire_name(req, req_len, q_end, &next) != 0 || next + 4 > req_len) {
            qd_keep = 0;
            q_end = DNS_HEADER_SIZE;
            break;
        }
        q_end = next + 4;
    }
    if (q_end > max_res_len || q_end > UINT16_MAX) {
        qd_keep = 0;
        q_end = DNS_HEADER_SIZE;
    }
    /* RFC 6891 §7: 質問の直後で切ってから OPT を付ける (要求の残りのバイトを残さない) */
    memcpy(res + DNS_HEADER_SIZE, req + DNS_HEADER_SIZE, q_end - DNS_HEADER_SIZE);
    res[4] = (uint8_t)(qd_keep >> 8); res[5] = (uint8_t)(qd_keep & 0xFF);
    res[6] = 0; res[7] = 0;
    res[8] = 0; res[9] = 0;
    uint16_t offset = (uint16_t)q_end;
    uint16_t arcount = 0;
    if (edns && edns->present) {
        edns->has_mqtype_query = false;
        edns->mqtype_count = 0;
        edns->send_expire = false;
        assemble_edns_opt(res, max_res_len, &offset, &arcount, edns, ext_rcode, is_tcp, cfg);
    }
    res[10] = (uint8_t)(arcount >> 8); res[11] = (uint8_t)(arcount & 0xFF);
    return offset;
}

/* dns_edns_resp.h: the EDNS checks of a request, shared by the query path and the AXFR / IXFR dispatch of the TCP worker */
edns_req_err_t edns_request_opt_check(const struct server_config_s *cfg, int parse_rc, edns_info_t *edns) {
    if (parse_rc < 0) return EDNS_REQ_OPT_UNUSABLE;
    if (edns->has_opt_overrun) return EDNS_REQ_OPT_OVERRUN;
    /* R-13: ecs-enable no のサーバーは ECS を実装していないものとして扱い、オプションを無視する
     * (AUDIT_FINDINGS §8 の決定。RFC 6891 §6.1.2: 知らないオプションは無視する)。rfc10029-mqtype no の MQTYPE も同じ。 */
    if (edns->has_malformed_ecs && !(cfg && cfg->ecs_enable)) edns->has_malformed_ecs = false;
    if (!cfg || !cfg->rfc10029_mqtype_enable) {
        edns->has_mqtype_query = false;
        edns->saw_invalid_mqtype_response_in_query = false;
        edns->mqtype_query_duplicated = false;
        edns->mqtype_count = 0;
    }
    return EDNS_REQ_OK;
}

int dns_build_badvers_response_qs(const dns_qsection_t *qs, const uint8_t *req, size_t req_len, uint8_t *res, size_t max_res_len,
                                  uint16_t qd_keep, edns_info_t *edns, bool is_tcp, struct server_config_s *cfg) {
    /* RFC 6891 §6.1.3: 応答の VERSION はこのサーバーが実装する最大 (0)。BADVERS = 16 は
     * 拡張 RCODE 1 (上位 8 ビット) とヘッダの RCODE 0 (下位 4 ビット) で表す */
    edns->version = 0;
    return dns_build_error_response_qs(qs, req, req_len, res, max_res_len, 0, 1, qd_keep, edns, is_tcp, cfg);
}

void assemble_edns_opt(uint8_t *res, size_t max_res_len,
                       uint16_t *offset_inout, uint16_t *arcount_inout,
                       edns_info_t *edns, uint8_t rcode_ext, bool is_tcp,
                       struct server_config_s *cfg) {
    uint16_t offset = *offset_inout;
    /* An OPT without options, which most answers have: none of what the rest of the function looks at one by one (each option needs its field here, whatever the configuration says).  The same octets */
    if (edns && !(edns->has_cookie | edns->has_mqtype_query | edns->has_nsid_query | edns->has_keepalive_query | edns->has_karidns_ext | edns->send_expire | edns->has_ecs | edns->delegation_ext) &&
        edns->ede_count == 0 && (size_t)offset + 11 <= max_res_len) {
        const uint16_t udp_size = edns->server_udp_size ? edns->server_udp_size : 1232;
        const uint8_t opt[11] = { 0, 0, 41, (uint8_t)(udp_size >> 8), (uint8_t)udp_size, rcode_ext, 0, edns->dnssec_ok ? 0x80 : 0, 0, 0, 0 };
        memcpy(res + offset, opt, sizeof(opt));
        *offset_inout = (uint16_t)(offset + sizeof(opt));
        (*arcount_inout)++;
        return;
    }
    uint16_t rdlen = 0;
    if (edns && edns->has_cookie) {
        rdlen += 4 + 8 + edns->server_cookie_len;
    }
    uint16_t ede_rdlen = 0;
    if (edns && edns->ede_count > 0) {
        for (uint16_t i = 0; i < edns->ede_count; i++) {
            ede_rdlen += 4 + 2;
            if (edns->ede_list[i].text[0] != '\0') {
                ede_rdlen += strlen(edns->ede_list[i].text);
            }
        }
    }
    rdlen += ede_rdlen;
    if (edns && edns->has_mqtype_query) {
        rdlen += 4 + (edns->mqtype_count * 2);
    }
    
    uint16_t nsid_len = 0;
    if (edns && edns->has_nsid_query && cfg && cfg->nsid_string) {
        nsid_len = (uint16_t)strlen(cfg->nsid_string);
        rdlen += 4 + nsid_len;
    }
    
    uint16_t keepalive_val = 0;
    bool include_keepalive = false;
    if (is_tcp && edns && edns->has_keepalive_query && cfg && (cfg->tcp_connection_reuse || t_resp_tls)) {
        if (cfg->tcp_advertised_set && !(t_resp_tls && cfg->tls_idle_timeout)) {
            /* tcp-advertised-timeout (BIND): what the option says, whatever the idle timeout is; 0 is allowed (RFC 7828 §3.3.2: close at once).  Over TLS too, but not in the place of tls-idle-timeout */
            keepalive_val = cfg->tcp_advertised_units;
        } else {
            const uint32_t ms = t_resp_tls ? cfg_tls_idle_ms(cfg) : cfg->tcp_idle_timeout > 0 ? cfg->tcp_idle_timeout : 10000;      /* the timeout of this session */
            keepalive_val = (uint16_t)(ms / 100 > 65535 ? 65535 : ms / 100);   /* the option field is 16 bits */
            if (keepalive_val == 0) keepalive_val = 1;
        }
        include_keepalive = true;
        rdlen += 4 + 2;
    }
    if (edns && edns->has_karidns_ext) {
        rdlen += 4 + 5;
    }
    if (edns && edns->send_expire) {
        rdlen += 4 + 4;
    }

    /* RFC 7871 §7.2.1: FAMILY, SOURCE PREFIX-LENGTH, ADDRESS は問い合わせと同じ値を返す (MUST)。
     * ADDRESS は SOURCE PREFIX-LENGTH 分のオクテット (§6)。長さとパディングは parse_edns_opt() で
     * 検査済みなので、受け取ったバイト列をそのまま返す。SCOPE の値は ADDRESS の長さに関係しない。 */
    uint8_t ecs_addr_bytes = 0;
    if (edns && edns->has_ecs && (!cfg || cfg->ecs_enable)) {
        ecs_addr_bytes = (uint8_t)((edns->ecs_source_prefix + 7) / 8);
        if (edns->ecs_family == 1 && ecs_addr_bytes > 4) ecs_addr_bytes = 4;
        else if (edns->ecs_family == 2 && ecs_addr_bytes > 16) ecs_addr_bytes = 16;
        else if (edns->ecs_family != 1 && edns->ecs_family != 2) ecs_addr_bytes = 0;
        rdlen += 4 + 4 + ecs_addr_bytes;
    }

    /* RFC 6891 §7: OPT 付きの問い合わせには OPT で応える。本文側は edns_opt_reserve_len()
     * 分を空けてあるので、入りきらないのは EDE が多い場合だけ。EDE (RFC 8914) は
     * 省略可能な補足情報なので、OPT ごと落とすより EDE を落とす。 */
    if ((size_t)offset + 11 + rdlen > max_res_len && edns && edns->ede_count > 0) {
        rdlen -= ede_rdlen;
        edns->ede_count = 0;
    }
    if ((size_t)offset + 11 + rdlen <= max_res_len) {
        res[offset++] = 0; // Root name
        res[offset++] = 0; res[offset++] = 41; // TYPE OPT
        uint16_t udp_size = (edns && edns->server_udp_size) ? edns->server_udp_size : 1232;
        res[offset++] = udp_size >> 8; res[offset++] = udp_size & 0xFF; // UDP Payload size
        
        res[offset++] = rcode_ext; 
        res[offset++] = 0; // Version (0)
        
        uint16_t flags = 0;
        if (edns && edns->dnssec_ok) flags |= 0x8000;
        if (edns && __builtin_expect(edns->delegation_ext, 0)) flags |= DNS_EDNS_FLAG_DE;   /* (draft-ietf-dnsop-delext-14 §4: MUST be copied into the response) */
        res[offset++] = flags >> 8; res[offset++] = flags & 0xFF;
        
        res[offset++] = rdlen >> 8; res[offset++] = rdlen & 0xFF; // RDLENGTH
        
        if (edns && edns->has_cookie) {
            uint16_t opt_len = 8 + edns->server_cookie_len;
            res[offset++] = 0; res[offset++] = 10; // Option Code: 10
            res[offset++] = opt_len >> 8; res[offset++] = opt_len & 0xFF; // Option Length
            memcpy(res + offset, edns->client_cookie, 8);
            offset += 8;
            if (edns->server_cookie_len > 0) {
                memcpy(res + offset, edns->server_cookie, edns->server_cookie_len);
                offset += edns->server_cookie_len;
            }
        }
        
        if (edns && edns->ede_count > 0) {
            for (uint16_t i = 0; i < edns->ede_count; i++) {
                uint16_t text_len = strlen(edns->ede_list[i].text);
                res[offset++] = 0; res[offset++] = 15; // Option Code: 15 (Extended DNS Error)
                res[offset++] = (2 + text_len) >> 8; res[offset++] = (2 + text_len) & 0xFF;  // Option Length
                res[offset++] = edns->ede_list[i].code >> 8; res[offset++] = edns->ede_list[i].code & 0xFF; // EDE Code
                if (text_len > 0) {
                    memcpy(res + offset, edns->ede_list[i].text, text_len);
                    offset += text_len;
                }
            }
        }
        
        if (edns && edns->has_mqtype_query) {
            res[offset++] = 0; res[offset++] = 21; // Option Code: 21 (MQTYPE-Response)
            uint16_t olen = edns->mqtype_count * 2;
            res[offset++] = olen >> 8; res[offset++] = olen & 0xFF; // Option Length
            for (uint16_t i = 0; i < edns->mqtype_count; i++) {
                res[offset++] = edns->mqtypes[i] >> 8;
                res[offset++] = edns->mqtypes[i] & 0xFF;
            }
        }
        
        if (edns && edns->has_nsid_query && cfg && cfg->nsid_string) {
            res[offset++] = 0; res[offset++] = 3; // Option Code: 3 (NSID)
            res[offset++] = nsid_len >> 8; res[offset++] = nsid_len & 0xFF;
            memcpy(res + offset, cfg->nsid_string, nsid_len);
            offset += nsid_len;
        }
        
        if (include_keepalive) {
            res[offset++] = 0; res[offset++] = 11; // Option Code: 11
            res[offset++] = 0; res[offset++] = 2;  // Option Length: 2
            res[offset++] = keepalive_val >> 8; res[offset++] = keepalive_val & 0xFF;
        }

        if (edns && edns->has_karidns_ext) {
            res[offset++] = (EDNS_OPTION_KARIDNS_EXT >> 8) & 0xFF;
            res[offset++] = EDNS_OPTION_KARIDNS_EXT & 0xFF;
            res[offset++] = 0; res[offset++] = 5; // Option Length: 5
            res[offset++] = edns->karidns_ext_version;
            res[offset++] = (edns->karidns_ext_hash >> 24) & 0xFF;
            res[offset++] = (edns->karidns_ext_hash >> 16) & 0xFF;
            res[offset++] = (edns->karidns_ext_hash >> 8) & 0xFF;
            res[offset++] = edns->karidns_ext_hash & 0xFF;
        }

        if (edns && edns->send_expire) {
            // RFC 7314 §3: EXPIRE, 長さ 4, 秒 (ネットワークバイトオーダ)
            res[offset++] = 0; res[offset++] = EDNS_OPTION_EXPIRE;
            res[offset++] = 0; res[offset++] = 4;
            res[offset++] = (edns->send_expire_value >> 24) & 0xFF;
            res[offset++] = (edns->send_expire_value >> 16) & 0xFF;
            res[offset++] = (edns->send_expire_value >> 8) & 0xFF;
            res[offset++] = edns->send_expire_value & 0xFF;
        }

        if (edns && edns->has_ecs && (!cfg || cfg->ecs_enable)) {
            uint16_t opt_len = 4 + ecs_addr_bytes;
            res[offset++] = 0; res[offset++] = 8; // Option Code: 8 (EDNS Client Subnet)
            res[offset++] = opt_len >> 8; res[offset++] = opt_len & 0xFF; // Option Length
            res[offset++] = edns->ecs_family >> 8; res[offset++] = edns->ecs_family & 0xFF;
            res[offset++] = edns->ecs_source_prefix;
            res[offset++] = edns->ecs_scope_prefix;
            if (ecs_addr_bytes > 0) {
                memcpy(res + offset, edns->ecs_addr, ecs_addr_bytes);
                offset += ecs_addr_bytes;
            }
        }
        
        (*arcount_inout)++;
    }
    *offset_inout = offset;
}
