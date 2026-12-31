/* dns_update_apply.c - the server side of RFC 2136 UPDATE: the prerequisite and update sections are checked and applied to the standby arena,
 * with the update-policy check (BIND 9.20 lib/dns/ssu.c dns_ssutable_checkrules()).  Moved out of src/lib/dns_wire.c (0.8 R4-2): only the
 * server applies an UPDATE, so dag, karicheck and the other tools no longer carry it.  The code is the same.  The update-policy types stay in
 * dns_wire.h: the configuration parser reads the rules into them. */
#include "dns_update_apply.h"
#include "dns_wire.h"
#include "dns_utils.h"
#include "dns_zone_parser.h"
#include "dns_zone_cut.h"
#include "dns_log.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static bool name_is_in_zone(const char *name, const char *zone_name) {
    return domain_name_is_at_or_below(name, zone_name);
}

/* RFC 2136 §3.4.1.2, RFC 6895 §3.1: TYPE 0、OPT (RFC 6891 §6.1.1) と 128-255 (QTYPE とメタタイプ:
 * ANY, AXFR, IXFR, MAILA, MAILB, TSIG, TKEY) はゾーンに置けない。未知の型は RFC 3597 に従って受け付ける。*/
static bool update_type_is_meta(uint16_t type) {
    return type == 0 || type == 41 || (type >= 128 && type <= 255);
}

/* RFC 4035 §2.5: CNAME と同じ名前に置けるのは RRSIG と NSEC だけ (BIND 9.20.32。KEY は含まない)。一覧は dns_type_beside_cname() (NSEC3 は
 * ゾーンの名前ではないので、そこでは別に扱う。UPDATE は CNAME の名前に NSEC3 を足さない)。*/
static bool type_may_coexist_with_cname(uint16_t type) {
    return type != 50 && dns_type_beside_cname(type);
}

static int update_bucket_head(const zone_arena_t *arena, const char *name) {
    return *zone_arena_slot(arena, name);
}

static bool update_rec_is_at(const dns_record_t *rec, const char *name) {
    return rec->name && strcasecmp(rec->name, name) == 0; // name == NULL は削除済み (tombstone)
}

/* 同じ名前に、type_code == type (type 255 は全型) のレコードがあるか。位置やタグのある RR は数えない (値のある前提条件と同じ)。*/
static bool update_zone_has(const zone_arena_t *arena, const char *name, uint16_t type) {
    for (int k = update_bucket_head(arena, name); k != -1; k = arena->records[k].next_record) {
        const dns_record_t *r = &arena->records[k];
        if (update_rec_is_at(r, name) && (type == 255 || r->type_code == type) && !dns_record_is_restricted(r)) return true;
    }
    return false;
}

/* An RR of the update section adds a Delegation Type, as `omits` one that makes a zone cut (DELEG) or another one */
static bool update_adds_deleg(uint16_t type, uint16_t class_val, bool omits) {
    return class_val != 255 && class_val != 254 && dns_type_is_delegation(type) && dns_type_ns_omitting(type) == omits;
}
/* ... at a name where none can be, whatever else the message does: the apex of the zone or a wildcard */
static bool update_deleg_nowhere(const char *name, const char *zone_name, uint16_t type, uint16_t class_val) {
    return (update_adds_deleg(type, class_val, true) || update_adds_deleg(type, class_val, false)) && (update_name_is_wildcard(name) || domain_names_match_ci(name, zone_name));
}
static bool update_is_cut(const zone_arena_t *arena, const char *name) {
    for (int k = update_bucket_head(arena, name); k != -1; k = arena->records[k].next_record)
        if (update_rec_is_at(&arena->records[k], name) && zone_cut_makes(arena->records[k].type_code, update_name_is_wildcard(name))) return true;
    return false;
}

static int update_find_rr(const zone_arena_t *arena, const dns_record_t *rr) {
    for (int k = update_bucket_head(arena, rr->name); k != -1; k = arena->records[k].next_record) {
        if (arena->records[k].name && compare_records(&arena->records[k], rr, true)) return k;
    }
    return -1;
}

/* WKS の ADDRESS と PROTOCOL。ゾーンファイル由来はテキスト、UPDATE 由来は wire (generic_data)。*/
static bool update_wks_key(const dns_record_t *rec, uint8_t addr[4], uint8_t *proto) {
    if (rec->generic_data && rec->generic_len >= 5) {
        memcpy(addr, rec->generic_data, 4);
        *proto = rec->generic_data[4];
        return true;
    }
    if (rec->rdata_count < 2 || !rec->rdata[0] || !rec->rdata[1]) return false;
    if (inet_pton(AF_INET, rec->rdata[0], addr) != 1) return false;
    return dns_wks_protocol_from_text(rec->rdata[1], proto);
}

static uint32_t update_soa_serial(const dns_record_t *soa) {
    return (soa->rdata_count >= 3 && soa->rdata[2]) ? (uint32_t)strtoul(soa->rdata[2], NULL, 10) : 0;
}

/* RFC 2136 §3.4.2.7: Update RR が置き換えるゾーンの RR か。CNAME, SOA と DNAME (RFC 6672 §5.2) は
 * 1 つしか置けないので RRset を置き換える。WKS は ADDRESS と PROTOCOL が同じなら置き換える。
 * それ以外は RDATA が同じ RR だけ。SOA は呼び出し側が選ぶ。
 * A record of the message has no location, time stamp or tag: it replaces only a record without one, the records that only some clients see stay */
static bool update_replaces(const dns_record_t *zrr, const dns_record_t *rr) {
    uint16_t t = rr->type_code;
    if (!dns_record_same_visibility(zrr, rr)) return false;
    if (t == 5 || t == 39) return true;
    if (t == 11) {
        uint8_t za[4], ra[4], zp, rp;
        if (update_wks_key(zrr, za, &zp) && update_wks_key(rr, ra, &rp) &&
            memcmp(za, ra, 4) == 0 && zp == rp) {
            return true;
        }
    }
    return compare_records(zrr, rr, true);
}

/* 追加する RR をワイヤー形式に書けるか。書けない RR はゾーンファイルと同じく落として警告し、変更として
 * 数えない (そうしないと、それだけの UPDATE でシリアルが上がり公開される: RFC 2136 §3.6)。UPDATE は
 * クエリの経路ではないので作業領域はスタックに取る */
static bool update_rr_encodable(const dns_record_t *rr) {
    uint8_t buf[65535]; /* review dns_wire.c [23]: stack, so there is no allocation failure to guess an answer for */
    return dns_record_canonical_rdata(rr, buf, sizeof(buf)) >= 0;
}

static int update_append_record(zone_arena_t *standby, const dns_record_t *rec) {
    if (standby->count >= standby->records_cap) {
        size_t new_cap = standby->records_cap == 0 ? 256 : standby->records_cap * 2;
        dns_record_t *new_arr = dns_records_grow(standby->records, standby->records_cap, new_cap);
        if (!new_arr) return -1;
        standby->records = new_arr;
        standby->records_cap = new_cap;
    }
    dns_record_t *new_rec = &standby->records[standby->count];
    *new_rec = *rec;
    dns_record_preparse_cache(standby, new_rec);

    // In-flight chain linking
    int *head = zone_arena_slot(standby, new_rec->name);
    new_rec->next_record = *head;
    *head = (int)standby->count;
    standby->count++;
    return 0;
}

/* RR の固定部 (NAME の後の TYPE, CLASS, TTL, RDLENGTH) を読み、offset を RR の次へ進める。*/
static int update_read_rr_fixed(const uint8_t *req, size_t req_len, size_t *offset, uint16_t *type, uint16_t *class_val, uint32_t *ttl, uint16_t *rdlen) {
    if (*offset + 10 > req_len) return -1;
    const uint8_t *p = req + *offset;
    *type = (uint16_t)((p[0] << 8) | p[1]);
    *class_val = (uint16_t)((p[2] << 8) | p[3]);
    *ttl = ((uint32_t)p[4] << 24) | ((uint32_t)p[5] << 16) | ((uint32_t)p[6] << 8) | p[7];
    *rdlen = (uint16_t)((p[8] << 8) | p[9]);
    *offset += 10 + (size_t)*rdlen;
    return *offset > req_len ? -1 : 0;
}
static int update_read_rr_header(const uint8_t *req, size_t req_len, size_t *offset, zone_arena_t *arena,
                                 char **name, uint16_t *type, uint16_t *class_val, uint32_t *ttl,
                                 uint16_t *rdlen) {
    if (expand_wire_name(req, req_len, *offset, offset, arena, name) != 0) return -1;
    return update_read_rr_fixed(req, req_len, offset, type, class_val, ttl, rdlen);
}

/* The prescan of one RR of the update section (§3.4.1.3) but its RDATA: 0, or the RCODE */
static int update_rr_rcode(const char *name, const char *zone_name, uint16_t type, uint16_t class_val, uint32_t ttl, uint16_t rdlen) {
    if (!name_is_in_zone(name, zone_name)) return 10; // NOTZONE
    if (class_val == 1) return update_type_is_meta(type) ? 1 : 0;                                                        /* the zone's class: an RR to add */
    if (class_val == 255) return ttl != 0 || rdlen != 0 || (type != 255 && update_type_is_meta(type)) ? 1 : 0;           // ANY
    if (class_val == 254) return ttl != 0 || update_type_is_meta(type) ? 1 : 0;                                          // NONE
    return 1; // FORMERR
}

/* BIND 9.20 parses the whole request before it looks at the zone (ns_client_request(): dns_message_parse(), getsection()): an RR of the
 * prerequisite or the update section whose RDATA its decoder refuses ends the request with the RCODE of that error (dns_result_torcode():
 * FORMERR mostly, dns_rdata_bind_rcode()), and so does RDATA where the section takes none (a prerequisite of class ANY / NONE, a delete of
 * class ANY: FORMERR, RFC 2136 2.4, 2.5.2) and an NSEC3 whose owner is not a base32hex hash (checkowner_nsec3(): "bad owner name", SERVFAIL).
 * The names of the RDATA may be compressed, as in any message (dns_rdata_message_form()).  0, or the RCODE.  No allocation (hard rule 1: a worker asks
 * as well, update_policy_prescan()): one RR at a time in buffers of the stack, and in a frame of its own, so that only a message that is looked at so closely needs them. */
static __attribute__((noinline)) int update_message_rdata_rcode(const uint8_t *req, size_t req_len, size_t offset, unsigned prcount, unsigned upcount) {
    char name[DNS_NAME_TEXT_SIZE];
    uint8_t buf[65535];
    for (unsigned i = 0; i < prcount + upcount; i++) {
        uint16_t type, class_val, rdlen;
        uint32_t ttl;
        if (expand_wire_name_to_buffer(req, req_len, offset, &offset, name, sizeof(name)) < 0 || update_read_rr_fixed(req, req_len, &offset, &type, &class_val, &ttl, &rdlen) != 0) return 1;
        const bool no_rdata = i < prcount ? (class_val == 255 || class_val == 254) : class_val == 255;   /* (message.c update()) */
        if (no_rdata) {
            if (rdlen != 0) return 1;
        } else {
            size_t mlen;
            const uint8_t *mrd = dns_rdata_message_form_buf(type, req, req_len, offset - rdlen, rdlen, buf, sizeof(buf), &mlen);
            if (!mrd) return 1;
            if (dns_rdata_structure_check(type, mrd, mlen, NULL) != DNS_RDF_OK) return dns_rdata_bind_rcode(type, mrd, mlen);
        }
        if (type == 50 && !dns_nsec3_owner_text_ok(name)) return 2;
    }
    return 0;
}

/* RFC 2136 §3.2.5 と §3.4.2.7 の疑似コードどおりに処理する。戻り値は RCODE。
 * standby は呼び出し側が active から複製したもので、0 以外を返したときは呼び出し側が捨てる
 * (§3.4.2.1, §3.7: UPDATE 全体を適用するか、何も適用しないか)。*/
int process_update_sections(const uint8_t *req, size_t req_len,
                             const char *zone_name,
                             zone_arena_t *standby,
                             update_result_t *out) {
    return process_update_sections_policy(req, req_len, zone_name, standby, out, NULL, NULL);
}

/* update-policy (lib/dns/ssu.c dns_ssutable_checkrules()): see dns_wire.h.  A name is a subdomain of another when it is at or below it. */
static bool upd_below(const char *name, const char *parent) { return domain_name_is_at_or_below(name, parent); }
static bool upd_proper_below(const char *name, const char *parent) { return upd_below(name, parent) && !domain_names_match_ci(name, parent); }

bool update_policy_allows(const update_policy_t *pol, const char *signer, const char *name, uint16_t type) {
    if (!pol || !signer || !name) return false;
    for (int i = 0; i < pol->count; i++) {
        const update_rule_t *r = &pol->rules[i];
        /* the identity: the signer's name, or *.suffix for a signer below suffix (dns_name_matcheswildcard() is a proper subdomain), or * for every signer */
        if (r->ident_wild ? !upd_proper_below(signer, update_wildcard_suffix(r->identity)) : !domain_names_match_ci(signer, r->identity)) continue;
        bool m = false;
        switch (r->mtype) {
            case UPD_NAME: m = domain_names_match_ci(name, r->name); break;
            case UPD_SUBDOMAIN: m = upd_below(name, r->name); break;
            case UPD_WILDCARD: m = upd_proper_below(name, update_wildcard_suffix(r->name)); break;
            case UPD_SELF: m = domain_names_match_ci(name, signer); break;
            case UPD_SELFSUB: m = upd_below(name, signer); break;
            case UPD_SELFWILD: m = upd_proper_below(name, signer); break;
            default: break;
        }
        if (!m) continue;
        if (r->ntypes == 0) {
            if (type == 2 || type == 6 || type == 46) continue;   /* isusertype(): not NS, SOA, RRSIG */
        } else {
            bool t = false;
            for (int k = 0; k < r->ntypes && !t; k++) t = r->types[k] == 255 || r->types[k] == type;
            if (!t) continue;
        }
        return r->grant;
    }
    return false;
}

/* update-policy refused the change of `name`/`type`: remember which, for the log (update_result_t) */
static void update_deny(update_result_t *out, const char *name, uint16_t type) {
    if (!out) return;
    out->why = UPD_WHY_POLICY;
    out->deny_type = type;
    snprintf(out->deny_name, sizeof(out->deny_name), "%s", name ? name : "");
}

int update_policy_prescan(const uint8_t *req, size_t req_len, const char *zone_name, const update_policy_t *pol, const char *signer, update_result_t *out,
                          bool (*all_types)(void *zone, const char *name, const update_policy_t *pol, const char *signer, uint16_t *denied), void *zone) {
    memset(out, 0, sizeof(*out));
    if (req_len < DNS_HEADER_SIZE) return 1; // FORMERR
    const uint16_t prcount = (uint16_t)(req[6] << 8 | req[7]), upcount = (uint16_t)(req[8] << 8 | req[9]);
    out->prcount = prcount;
    out->upcount = upcount;
    if ((req[4] << 8 | req[5]) != 1) return 1;
    if ((size_t)prcount + (size_t)upcount > 1000) {
        out->why = UPD_WHY_TOO_MANY;
        return 5; // REFUSED
    }
    char name[DNS_NAME_TEXT_SIZE];
    size_t offset = DNS_HEADER_SIZE;
    if (expand_wire_name_to_buffer(req, req_len, offset, &offset, name, sizeof(name)) < 0 || offset + 4 > req_len) return 1;
    offset += 4;
    const size_t first = offset;
    int rcode = 0;
    for (unsigned i = 0; i < (unsigned)prcount + upcount && !rcode; i++) {
        uint16_t type, class_val, rdlen;
        uint32_t ttl;
        if (expand_wire_name_to_buffer(req, req_len, offset, &offset, name, sizeof(name)) < 0 || update_read_rr_fixed(req, req_len, &offset, &type, &class_val, &ttl, &rdlen) != 0) return 1;
        if (i < prcount) continue;
        rcode = update_rr_rcode(name, zone_name, type, class_val, ttl, rdlen);
        if (rcode) break;
        if (update_deleg_nowhere(name, zone_name, type, class_val)) {      /* (before the policy, as below) */
            out->why = UPD_WHY_DELEG;
            rcode = 5; // REFUSED
            break;
        }
        uint16_t denied = type;
        if (class_val == 255 && type == 255 ? all_types(zone, name, pol, signer, &denied) : update_policy_allows(pol, signer, name, type)) continue;
        update_deny(out, name, denied);
        rcode = 5; // REFUSED
    }
    if (!rcode) return 0;
    /* a message that BIND cannot parse gets that answer, whatever its policy says of an RR before the bad one */
    const int parse_rcode = update_message_rdata_rcode(req, req_len, first, prcount, upcount);
    if (!parse_rcode) return rcode;
    out->why = UPD_WHY_NONE;
    out->deny_name[0] = '\0';
    return parse_rcode;
}

int process_update_sections_policy(const uint8_t *req, size_t req_len,
                             const char *zone_name,
                             zone_arena_t *standby,
                             update_result_t *out,
                             const update_policy_t *pol, const char *signer) {
    update_result_t result;
    memset(&result, 0, sizeof(result));
    if (out) *out = result;
    if (req_len < DNS_HEADER_SIZE) return 1; // FORMERR
    uint16_t zocount = (req[4] << 8) | req[5];
    uint16_t prcount = (req[6] << 8) | req[7];
    uint16_t upcount = (req[8] << 8) | req[9];

    result.prcount = prcount;
    result.upcount = upcount;
    if (out) *out = result;

    // §3.1.1: Zone Section は 1 つで ZTYPE は SOA (FORMERR)。ZNAME/ZCLASS が自分のゾーンでなければ NOTAUTH。
    if (zocount != 1) return 1; // FORMERR

    // Prevent DoS: Hard limit on number of updates per message
    if ((size_t)prcount + (size_t)upcount > 1000) {
        if (out) out->why = UPD_WHY_TOO_MANY;
        return 5; // REFUSED
    }

    size_t offset = DNS_HEADER_SIZE;
    char *zname;
    if (expand_wire_name(req, req_len, offset, &offset, standby, &zname) != 0) return 1;
    if (offset + 4 > req_len) return 1;
    uint16_t ztype = (req[offset] << 8) | req[offset + 1];
    uint16_t zone_class = (req[offset + 2] << 8) | req[offset + 3];
    offset += 4;
    const int parse_rcode = update_message_rdata_rcode(req, req_len, offset, prcount, upcount);
    if (parse_rcode) return parse_rcode;

    if (ztype != 6) return 1; // SOA
    // ゾーンはすべて IN。ANY/NONE を ZCLASS にすると RR のクラスの区別ができない。
    if (zone_class != 1 || !domain_names_match_ci(zname, zone_name)) return 9; // NOTAUTH

    if (build_zone_index(standby, true) != 0) return 2; // SERVFAIL on OOM

    // Prerequisite Section (§3.2.5)
    uint32_t temp_offsets[1000]; // CLASS が ZCLASS の前提条件 (値に依存する RRset の存在, §3.2.3) の位置
    int temp_count = 0;
    for (int i = 0; i < prcount; i++) {
        size_t rec_start_offset = offset;
        char *name;
        uint16_t type, class_val, rdlen;
        uint32_t ttl;
        if (update_read_rr_header(req, req_len, &offset, standby, &name, &type, &class_val, &ttl, &rdlen) != 0) return 1;
        if (ttl != 0) return 1; // FORMERR (§3.2.1-§3.2.3)
        if (!name_is_in_zone(name, zone_name)) return 10; // NOTZONE

        if (class_val == 255) { // ANY
            if (rdlen != 0) return 1;
            if (!update_zone_has(standby, name, type)) return type == 255 ? 3 : 8; // NXDOMAIN / NXRRSET
        } else if (class_val == 254) { // NONE
            if (rdlen != 0) return 1;
            if (update_zone_has(standby, name, type)) return type == 255 ? 6 : 7; // YXDOMAIN / YXRRSET
        } else if (class_val == zone_class) {
            temp_offsets[temp_count++] = (uint32_t)rec_start_offset;
        } else {
            return 1; // FORMERR
        }
    }
    dns_record_t *temp = NULL;
    if (temp_count > 0) {
        temp = arena_alloc(standby, (size_t)temp_count * sizeof(dns_record_t));
        if (!temp) return 2; // SERVFAIL
    }
    for (int i = 0; i < temp_count; i++) {
        size_t temp_offset = temp_offsets[i];
        memset(&temp[i], 0, sizeof(temp[i]));
        uint16_t dummy_type;
        if (parse_resource_record(req, req_len, &temp_offset, standby, &temp[i], &dummy_type) != 0) return 1;
    }
    /* §3.2.3: <NAME, TYPE> ごとに RRset を作り、ゾーンの RRset と集合として等しいか
     * (同じメンバーで、多くも少なくもない) を比べる。TTL は比べない。位置やタグのある RR は数えない。*/
    for (int i = 0; i < temp_count; i++) {
        const dns_record_t *first = &temp[i];
        bool seen = false;
        for (int j = 0; j < i && !seen; j++) {
            seen = temp[j].type_code == first->type_code && strcasecmp(temp[j].name, first->name) == 0;
        }
        if (seen) continue;
        for (int j = i; j < temp_count; j++) {
            if (temp[j].type_code != first->type_code || strcasecmp(temp[j].name, first->name) != 0) continue;
            if (update_find_rr(standby, &temp[j]) < 0) return 8; // NXRRSET
        }
        for (int k = update_bucket_head(standby, first->name); k != -1; k = standby->records[k].next_record) {
            const dns_record_t *zrr = &standby->records[k];
            if (!update_rec_is_at(zrr, first->name) || zrr->type_code != first->type_code || dns_record_is_restricted(zrr)) continue;
            bool member = false;
            for (int j = i; j < temp_count && !member; j++) {
                member = compare_records(zrr, &temp[j], true);
            }
            if (!member) return 8; // NXRRSET
        }
    }

    // Update Section prescan (§3.4.1.3): エラーはゾーンを変える前にすべて検出する。
    size_t update_offset = offset;
    for (int i = 0; i < upcount; i++) {
        char *name;
        uint16_t type, class_val, rdlen;
        uint32_t ttl;
        if (update_read_rr_header(req, req_len, &offset, standby, &name, &type, &class_val, &ttl, &rdlen) != 0) return 1;
        const int rr_rcode = update_rr_rcode(name, zone_name, type, class_val, ttl, rdlen);
        if (rr_rcode) return rr_rcode;
        if (update_deleg_nowhere(name, zone_name, type, class_val)) {
            if (out) out->why = UPD_WHY_DELEG;
            return 5; // REFUSED
        }
        /* (RDATA that does not have the structure of its type was refused before anything else, update_message_rdata_rcode()) */
        /* update-policy: nothing has been changed yet, so a refusal leaves the zone as it is (lib/ns/update.c: "denied by update-policy" is REFUSED) */
        if (pol) {
            if (class_val == 255 && type == 255) {
                /* every RRset of the name goes: each type that is there must be allowed (ssu_checkall()); not the records with a location or a tag, which stay */
                for (int k = update_bucket_head(standby, name); k != -1; k = standby->records[k].next_record) {
                    if (!update_rec_is_at(&standby->records[k], name) || dns_record_is_restricted(&standby->records[k])) continue;
                    if (!update_policy_allows(pol, signer, name, standby->records[k].type_code)) { update_deny(out, name, standby->records[k].type_code); return 5; } // REFUSED
                }
            } else if (!update_policy_allows(pol, signer, name, type)) {
                update_deny(out, name, type);
                return 5; // REFUSED
            }
        }
    }

    // Update Section (§3.4.2.7)。規則に合わない Update RR はエラーにせず無視する (next [rr])。
    offset = update_offset;
    for (int i = 0; i < upcount; i++) {
        size_t rec_start_offset = offset;
        char *name;
        uint16_t type, class_val, rdlen;
        uint32_t ttl;
        if (update_read_rr_header(req, req_len, &offset, standby, &name, &type, &class_val, &ttl, &rdlen) != 0) return 1;
        bool at_apex = domain_names_match_ci(name, zone_name);

        if (class_val == 255) { // ANY: RRset (TYPE ANY なら名前の全 RRset) を削除
            // §3.4.2.3: 頂点の SOA と NS は削除しない。位置やタグのある RR も残す (update_replaces() と同じ)
            if (at_apex && (type == 6 || type == 2)) continue;
            for (int k = update_bucket_head(standby, name); k != -1; k = standby->records[k].next_record) {
                dns_record_t *zrr = &standby->records[k];
                if (!update_rec_is_at(zrr, name) || (type != 255 && zrr->type_code != type) || dns_record_is_restricted(zrr)) continue;
                if (at_apex && (zrr->type_code == 6 || zrr->type_code == 2)) continue;
                zrr->name = NULL; // Tombstone delete
                result.changed = true;
            }
            continue;
        }

        size_t temp_offset = rec_start_offset;
        dns_record_t rr;
        memset(&rr, 0, sizeof(rr));
        uint16_t dummy_type;
        if (parse_resource_record(req, req_len, &temp_offset, standby, &rr, &dummy_type) != 0) return 1;

        if (class_val == 254) { // NONE: RDATA が同じ RR を削除
            // §3.4.2.4: SOA は削除しない。頂点に残った最後の NS も削除しない。
            if (type == 6) continue;
            if (type == 2 && at_apex) {
                int apex_ns = 0;
                for (int k = update_bucket_head(standby, name); k != -1; k = standby->records[k].next_record) {
                    if (update_rec_is_at(&standby->records[k], name) && standby->records[k].type_code == 2 && !dns_record_is_restricted(&standby->records[k])) apex_ns++;
                }
                if (apex_ns <= 1) continue;
            }
            for (int k = update_bucket_head(standby, name); k != -1; k = standby->records[k].next_record) {
                if (standby->records[k].name && compare_records(&standby->records[k], &rr, true)) {
                    standby->records[k].name = NULL; // Tombstone delete
                    result.changed = true;
                }
            }
            continue;
        }

        // ZCLASS: 追加 (§3.4.2.2)
        // CNAME と他のデータは共存しない (RFC 1034 §3.6.2, RFC 4035 §2.5)。衝突する Update RR は無視する。
        bool conflict = false;
        for (int k = update_bucket_head(standby, name); k != -1 && !conflict; k = standby->records[k].next_record) {
            const dns_record_t *zrr = &standby->records[k];
            if (!update_rec_is_at(zrr, name)) continue;
            if (type == 5) {
                conflict = zrr->type_code != 5 && !type_may_coexist_with_cname(zrr->type_code);
            } else if (!type_may_coexist_with_cname(type)) {
                conflict = zrr->type_code == 5;
            }
        }
        if (conflict) continue;

        // SOA は頂点の SOA より新しいシリアル (RFC 1982) のときだけ置き換える。それ以外は無視 (§3.6)。
        // 位置やタグの無い SOA を置き換える。無ければ最初に見つかった SOA。
        int soa_idx = -1;
        if (type == 6) {
            for (int k = update_bucket_head(standby, name); k != -1; k = standby->records[k].next_record) {
                const dns_record_t *zrr = &standby->records[k];
                if (!update_rec_is_at(zrr, name) || zrr->type_code != 6) continue;
                const bool plain = !dns_record_is_restricted(zrr);
                if (soa_idx < 0 || plain) soa_idx = k;
                if (plain) break;
            }
            if (soa_idx < 0 || !serial_is_newer(update_soa_serial(&rr), update_soa_serial(&standby->records[soa_idx]))) continue;
        }

        if (!update_rr_encodable(&rr)) {
            syslog(LOG_WARNING, "[Update] zone '%s': ignored an RR for '%s' type %u that cannot be encoded",
                   zone_name, name, (unsigned)type);
            continue;
        }

        bool replaced = false;
        for (int k = update_bucket_head(standby, name); k != -1 && !replaced; k = standby->records[k].next_record) {
            dns_record_t *zrr = &standby->records[k];
            if (type == 6 ? k != soa_idx : (!update_rec_is_at(zrr, name) || zrr->type_code != type || !update_replaces(zrr, &rr))) continue;
            replaced = true;
            if (compare_records(zrr, &rr, false)) break; // 同じ RR (TTL も同じ): 変化なし
            int next = zrr->next_record;
            *zrr = rr;
            zrr->next_record = next;
            dns_record_preparse_cache(standby, zrr);
            result.changed = true;
            if (type == 6) {
                result.soa_replaced = true;
                result.soa_serial = update_soa_serial(&rr);
            }
        }
        if (replaced) continue;

        if (update_append_record(standby, &rr) != 0) return 2; // SERVFAIL (§3.4.2.1)
        result.changed = true;
    }

    /* the Delegation Types that only go with a zone cut: whether the name is one is known when every RR has been applied */
    offset = update_offset;
    for (int i = 0; i < upcount; i++) {
        char *name;
        uint16_t type, class_val, rdlen;
        uint32_t ttl;
        if (update_read_rr_header(req, req_len, &offset, standby, &name, &type, &class_val, &ttl, &rdlen) != 0) return 1;
        if (update_adds_deleg(type, class_val, false) && update_zone_has(standby, name, type) && !update_is_cut(standby, name)) {
            if (out) out->why = UPD_WHY_DELEG;
            return 5; // REFUSED
        }
    }

    // Compaction pass: remove tombstoned records
    size_t write_idx = 0;
    for (size_t read_idx = 0; read_idx < standby->count; read_idx++) {
        if (standby->records[read_idx].name != NULL) {
            if (write_idx != read_idx) {
                standby->records[write_idx] = standby->records[read_idx];
            }
            write_idx++;
        }
    }
    standby->count = write_idx;

    if (out) *out = result;
    return 0; // NOERROR
}
