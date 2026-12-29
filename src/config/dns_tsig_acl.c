#define OPENSSL_SUPPRESS_DEPRECATED 1
#include "dns_tsig_acl.h"
#include <openssl/evp.h>
#include "dns_log.h"
#include "dns_utils.h"
#include "dns_zone_parser.h"

#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <time.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <ifaddrs.h>
#include <net/if.h>
#endif

bool check_acl(const char *client_ip, char **acl_list, int acl_count) {
    if (!client_ip || !acl_list || acl_count <= 0) return false;
    for (int i = 0; i < acl_count; i++) {
        char *rule = acl_list[i];
        /* [L-2] NULL エントリーに対する防御的チェック */
        if (!rule) continue;
        bool is_deny;
        const char *target = acl_rule_split(rule, &is_deny);
        if (match_cidr(client_ip, target)) {
            return !is_deny;
        }
    }
    return false;
}

bool check_acl_bin(const char *client_ip, const acl_entry_t *parsed, int count) {
    if (!client_ip || !parsed || count <= 0) return false;
    uint8_t a[16];
    int family = -1;                        /* (-1: not parsed yet: a list without a valid entry needs no text) */
    for (int i = 0; i < count; i++) {
        if (!parsed[i].cidr.valid) continue;
        if (family < 0) {
            family = ip_text_parse(client_ip, a);
            if (family == 0) return false;   /* (as before: a text that is no address matches nothing, `any` included) */
        }
        if (cidr_entry_match(&parsed[i].cidr, family, a)) {
            return !parsed[i].is_deny;
        }
    }
    return false;
}

/* ---- zone ACLs: allow-transfer, allow-update, transfer-acl-match / update-acl-match, acl-ceiling (B7a, D14) ---- */

/* RFC 8945 §5.2: key_name is the key the request was verified with (NULL: no TSIG, or one that did not verify) */
static bool addr_list_match(const char *client_ip, char **list, const acl_entry_t *parsed, int count) {
    if (count <= 0) return false;
    return parsed ? check_acl_bin(client_ip, parsed, count) : check_acl(client_ip, list, count);
}

/* Is the client inside options { database { acl-ceiling } }?  The ceiling is a list of addresses and key names: a client is
 * inside when its address matches an address entry (a "!" entry excludes, first match decides, like every address list) or
 * the request is signed with a listed key.  No ceiling configured (or no database block) = nobody is inside. */
static bool ceiling_allows(const server_config_t *cfg, const char *client_ip, const char *key_name) {
    if (!db_acl_ceiling_configured(cfg)) return false;
    const database_config_t *d = &cfg->database;
    bool addr_in = client_ip && addr_list_match(client_ip, d->acl_ceiling, d->acl_ceiling_parsed, d->acl_ceiling_count);
    bool key_in = false;
    for (int i = 0; key_name && i < d->acl_ceiling_keys_count && !key_in; i++)
        key_in = tsig_key_names_equal(key_name, d->acl_ceiling_keys[i]);
    /* acl-ceiling-match all (B7b): both kinds of entry must match, so a request must come from a listed address and be
     * signed with a listed key (BIND's ACLs cannot say that).  With only one kind listed that kind decides, and so it does
     * for "any", which is the meaning B7a had. */
    if (d->acl_ceiling_match == ACL_MATCH_ALL && d->acl_ceiling_count > 0 && d->acl_ceiling_keys_count > 0)
        return addr_in && key_in;
    return addr_in || key_in;
}

bool db_ceiling_allows_address(const server_config_t *cfg, const char *client_ip) {
    if (!db_acl_ceiling_configured(cfg) || !client_ip) return false;
    const database_config_t *d = &cfg->database;
    return addr_list_match(client_ip, d->acl_ceiling, d->acl_ceiling_parsed, d->acl_ceiling_count);
}

/* ---- `port` and `transport` in front of an allow-transfer list ---- */

static bool xfr_only_fits(const xfr_only_t *only, const xfr_via_t *via) {
    return (only->port == 0 || only->port == via->port) && (only->transport == XFR_OVER_ANY || only->transport == via->transport);
}

/* `transport tls`: the list alone is not enough (dns_tsig_acl.h).  signed_as_named: the request is signed with a key that the list or the zone names */
static bool xfr_tls_proved(const xfr_only_t *only, const xfr_via_t *via, bool signed_as_named) {
    return only->transport != XFR_OVER_TLS || via->client_cert || signed_as_named;
}

uint16_t xfr_local_port(const server_config_t *cfg, const void *sa, bool udp) {
    uint16_t port = 0;
    if (sa && ((const struct sockaddr *)sa)->sa_family == AF_INET) port = ntohs(((const struct sockaddr_in *)sa)->sin_port);
    else if (sa && ((const struct sockaddr *)sa)->sa_family == AF_INET6) port = ntohs(((const struct sockaddr_in6 *)sa)->sin6_port);
    if (port != 0 || !udp || !cfg) return port;
    for (int i = 0; i < cfg->listen_count; i++) {
        if (i > 0 && cfg->listen[i].port != port) return 0;
        port = cfg->listen[i].port;
    }
    return port;
}

/* The listener at this address and port, and its ca-file.  NULL: there is no such listener, or it has none */
static const tls_listen_t *listener_ca(const server_config_t *cfg, const listen_addr_t *a, const char **file) {
    for (int i = 0; cfg && i < cfg->tls_listen_count; i++) {
        const tls_listen_t *const l = &cfg->tls_listen[i];
        if (!listen_addr_same(&l->a, a)) continue;
        *file = cfg->tls_profiles[l->profile].ca_file;
        return *file ? l : NULL;
    }
    return NULL;
}

bool xfr_cert_counts(const server_config_t *cfg, const xfr_cert_t *cert) {
    const char *file;
    if (!cert->shown || !cert->listener) return false;
    const tls_listen_t *const l = listener_ca(cfg, cert->listener, &file);
    return l && (int32_t)(cert->set - l->ca_since) >= 0;
}

void tls_ca_since(server_config_t *next, const server_config_t *active, uint32_t reload) {
    for (int i = 0; i < next->tls_listen_count; i++) {
        tls_listen_t *const l = &next->tls_listen[i];
        const char *file, *before = NULL;
        if (!listener_ca(next, &l->a, &file)) continue;
        const tls_listen_t *const was = listener_ca(active, &l->a, &before);
        l->ca_since = was && strcmp(before, file) == 0 ? was->ca_since : reload;
    }
}

xfr_only_listeners_t xfr_only_listeners(const server_config_t *cfg, const xfr_only_t *only) {
    xfr_only_listeners_t n = { 0, 0, 0 };
    for (int i = 0; i < cfg->listen_count; i++)
        if (only->transport != XFR_OVER_TLS && (only->port == 0 || only->port == cfg->listen[i].port)) n.listeners++;
    for (int i = 0; i < cfg->listen_stmt_count; i++) {      /* as written, not tls_listen: an address that no interface has (yet) does not make a configuration wrong */
        const listen_stmt_t *const s = &cfg->listen_stmts[i];
        const int port = s->port ? s->port : cfg->tls_port ? cfg->tls_port : KARIDNS_TLS_DEFAULT_PORT;
        if (s->tls[0] == '\0' || only->transport == XFR_OVER_TCP || (only->port != 0 && only->port != port) || !aml_admits_unsigned(s->list)) continue;      /* ({ none; }: no listener) */
        n.listeners++;
        for (int p = 0; p < cfg->tls_profile_count; p++) {
            const tls_profile_t *const t = &cfg->tls_profiles[p];
            if (strcasecmp(t->name, s->tls) != 0) continue;
            n.with_ca += t->ca_file != NULL;
            n.with_tls13 += t->protocols == 0 || (t->protocols & TLS_PROTO_1_3);
        }
    }
    return n;
}

static const char k_unproved[] = "allow-transfer transport tls: neither a client certificate that the ca-file in force has accepted nor a TSIG with a key that the list or the zone's tsig-key names";

/* *why: only changed for a request that `transport tls` alone refuses */
static bool transfer_flat_decide(const server_config_t *cfg, const zone_config_t *zcfg, const char *client_ip, const char *key_name, const xfr_via_t *via, const char **why) {
    if (!zcfg || !client_ip) return false;
    const zone_ext_t *x = zext(zcfg);
    if (!xfr_only_fits(&x->allow_transfer_only, via)) return false;
    const char *const zk = config_transfer_zone_key(cfg, zcfg, NULL);
    /* a database ACL that names a key karidns.conf does not (or no longer) define refuses everybody (design 1.3) */
    for (int i = 0; x->db_acl_ceiling && i < x->tsig_keys_count; i++)
        if (!find_tsig_key_by_name(cfg, x->tsig_keys[i])) return false;
    bool has_acl = x->allow_transfer_count > 0;
    bool has_keys = x->tsig_keys_count > 0 || zk;
    bool acl_ok = has_acl && addr_list_match(client_ip, x->allow_transfer, x->allow_transfer_parsed, x->allow_transfer_count);
    bool key_ok = false;
    for (int i = 0; key_name && i < x->tsig_keys_count && !key_ok; i++)
        key_ok = tsig_key_names_equal(key_name, x->tsig_keys[i]);
    if (key_name && !key_ok && zk) key_ok = tsig_key_names_equal(key_name, zk);
    bool allowed = false;
    if (has_acl && has_keys)         /* both kinds of entry: AND unless the zone says "any" (D14) */
        allowed = x->transfer_acl_match == ACL_MATCH_ANY ? (acl_ok || key_ok) : (acl_ok && key_ok);
    else if (has_acl)
        allowed = acl_ok;
    else if (has_keys)
        allowed = key_ok;
    if (allowed && x->db_acl_ceiling) allowed = ceiling_allows(cfg, client_ip, key_name);
    if (!allowed || xfr_tls_proved(&x->allow_transfer_only, via, key_ok)) return allowed;
    *why = k_unproved;
    return false;
}

bool zone_transfer_acl_allows(const server_config_t *cfg, const zone_config_t *zcfg, const char *client_ip, const char *key_name, const xfr_via_t *via) {
    const char *why = NULL;
    return transfer_flat_decide(cfg, zcfg, client_ip, key_name, via, &why);
}

/* an allow-update entry is a key name when it is no address, prefix, any or none (the list keeps both kinds) */
static bool update_entry_is_key(const char *e, const acl_entry_t *parsed, int i) {
    if (!e || e[0] == '!' || e[0] == '\0' || strcmp(e, "none") == 0) return false;
    if (parsed) return !parsed[i].cidr.valid;
    cidr_entry_t tmp;
    return !cidr_entry_parse(&tmp, e);
}

bool zone_update_acl_allows(const server_config_t *cfg, const zone_config_t *zcfg, const char *client_ip,
                            const char *key_name) {
    if (!zcfg || !client_ip) return false;
    const zone_ext_t *x = zext(zcfg);
    if (x->allow_update_count <= 0) return false;
    for (int i = 0; x->db_acl_ceiling && i < x->allow_update_count; i++)       /* as for transfers: a key that is not defined */
        if (update_entry_is_key(x->allow_update[i], x->allow_update_parsed, i) && !find_tsig_key_by_name(cfg, x->allow_update[i]))
            return false;
    bool addr_ok = addr_list_match(client_ip, x->allow_update, x->allow_update_parsed, x->allow_update_count);
    bool any_key_ok = false;                 /* the signing key is named by an entry (any entry: the file zone rule since R-30) */
    bool addr_present = false, key_present = false, key_ok = false;
    for (int i = 0; i < x->allow_update_count; i++) {
        const char *e = x->allow_update[i];
        bool is_key = update_entry_is_key(e, x->allow_update_parsed, i);
        if (is_key) key_present = true;
        else addr_present = true;
        if (key_name && e && tsig_key_names_equal(key_name, e)) {
            any_key_ok = true;
            if (is_key) key_ok = true;
        }
    }
    bool allowed;
    if (x->update_acl_match == ACL_MATCH_ALL)    /* every kind of entry that is there must match (PowerDNS: address and key) */
        allowed = addr_present && key_present ? (addr_ok && key_ok) : (addr_present ? addr_ok : key_ok);
    else                                         /* the default: the address matches, or the signing key is named */
        allowed = addr_ok || any_key_ok;
    if (allowed && x->db_acl_ceiling) allowed = ceiling_allows(cfg, client_ip, key_name);
    return allowed;
}

tsig_key_t *find_tsig_key_by_name(const server_config_t *cfg, const char *key_name) {
    if (!cfg || !key_name || !*key_name) return NULL;
    for (tsig_key_t *k = cfg->keys; k; k = k->next) {
        if (k->name && tsig_key_names_equal(k->name, key_name)) return k;
    }
    return NULL;
}

/* the keys only the view view_name has (NULL: none) */
static tsig_key_t *view_own_keys(const server_config_t *cfg, const char *view_name) {
    if (!cfg || !view_name || !*view_name) return NULL;
    for (const view_config_t *v = cfg->views; v; v = v->next)
        if (v->name && strcasecmp(v->name, view_name) == 0) return v->keys;
    return NULL;
}

tsig_key_t *find_tsig_key_in_view(const server_config_t *cfg, const char *view_name, const char *key_name) {
    if (!cfg || !key_name || !*key_name) return NULL;
    for (tsig_key_t *k = view_own_keys(cfg, view_name); k; k = k->next)
        if (k->name && tsig_key_names_equal(k->name, key_name)) return k;
    return find_tsig_key_by_name(cfg, key_name);
}

bool tsig_key_names_equal(const char *a, const char *b) {
    return domain_names_match_ci(a, b);
}

/* config_tsig_key_used(): the places that name a TSIG key.  Each helper returns true at the first one and writes its description. */
static bool kuse_aml(const aml_t *l, const char *key, char *where, size_t wsz, const char *what, const char *scope) {
    if (!l || !aml_takes_key(l, key)) return false;
    snprintf(where, wsz, "%s%s%s", scope, scope[0] ? " " : "", what);
    return true;
}

static bool kuse_acl_set(const acl_set_t *s, const char *key, char *where, size_t wsz, const char *scope) {
    return kuse_aml(s->query, key, where, wsz, "allow-query", scope) || kuse_aml(s->query_on, key, where, wsz, "allow-query-on", scope) ||
           kuse_aml(s->transfer, key, where, wsz, "allow-transfer", scope) || kuse_aml(s->update, key, where, wsz, "allow-update", scope) ||
           kuse_aml(s->notify, key, where, wsz, "allow-notify", scope) || kuse_aml(s->match, key, where, wsz, "match-clients", scope) ||
           kuse_aml(s->match_dst, key, where, wsz, "match-destinations", scope);
}

static bool kuse_targets(const notify_target_t *t, int n, const char *key, char *where, size_t wsz, const char *what, const char *scope) {
    for (int i = 0; i < n; i++)
        if (t[i].key && tsig_key_names_equal(t[i].key, key)) {
            snprintf(where, wsz, "%s%s%s", scope, scope[0] ? " " : "", what);
            return true;
        }
    return false;
}

static bool kuse_servers(const server_stmt_t *s, const char *key, char *where, size_t wsz, const char *scope) {
    for (; s; s = s->next)
        if ((s->set & SV_KEYS) && s->key && tsig_key_names_equal(s->key, key)) {
            snprintf(where, wsz, "%s%sserver statement at %s (keys)", scope, scope[0] ? " " : "", s->loc);
            return true;
        }
    return false;
}

bool config_tsig_key_used(const server_config_t *cfg, const char *key, char *where, size_t wsz) {
    if (!cfg || !key || !where || wsz == 0) return false;
    where[0] = '\0';
    char scope[200];
    const view_config_t *v;
    const zone_config_t *z;
    CONFIG_FOR_EACH_ZONE(cfg, v, z) {
        const zone_ext_t *x = zext(z);
        snprintf(scope, sizeof(scope), "zone '%.80s'", z->domain ? z->domain : "");
        if (x->tsig_key && tsig_key_names_equal(x->tsig_key, key)) {
            snprintf(where, wsz, "%s tsig-key", scope);
            return true;
        }
        for (int i = 0; i < x->tsig_keys_count; i++)
            if (x->tsig_keys[i] && tsig_key_names_equal(x->tsig_keys[i], key)) {
                snprintf(where, wsz, "%s allow-transfer", scope);
                return true;
            }
        if (kuse_acl_set(&x->acl, key, where, wsz, scope) || kuse_targets(x->masters, x->masters_count, key, where, wsz, "primaries", scope) ||
            kuse_targets(x->also_notify, x->also_notify_count, key, where, wsz, "also-notify", scope))
            return true;
        if (x->upd_policy)
            for (int i = 0; i < x->upd_policy->count; i++) {
                const update_rule_t *r = &x->upd_policy->rules[i];
                if (!r->ident_wild && tsig_key_names_equal(r->identity, key)) {
                    snprintf(where, wsz, "%s update-policy", scope);
                    return true;
                }
            }
    }
    for (v = cfg->views; v; v = v->next) {
        snprintf(scope, sizeof(scope), "view '%.80s'", v->name ? v->name : "");
        if (kuse_acl_set(&v->acl, key, where, wsz, scope) || kuse_targets(v->also_notify, v->also_notify_count, key, where, wsz, "also-notify", scope) ||
            kuse_servers(v->servers, key, where, wsz, scope))
            return true;
    }
    if (kuse_acl_set(&cfg->acl, key, where, wsz, "options") || kuse_targets(cfg->also_notify, cfg->also_notify_count, key, where, wsz, "also-notify", "options") ||
        kuse_servers(cfg->servers, key, where, wsz, ""))
        return true;
    for (const acl_def_t *a = cfg->acls; a; a = a->next) {
        snprintf(scope, sizeof(scope), "acl '%.80s'", a->name ? a->name : "");
        if (a->aml && aml_takes_key(a->aml, key)) {
            snprintf(where, wsz, "%s", scope);
            return true;
        }
    }
    for (const remote_list_t *r = cfg->remote_lists; r; r = r->next) {
        snprintf(scope, sizeof(scope), "list '%.80s'", r->name ? r->name : "");
        if (kuse_targets(r->items, r->count, key, where, wsz, "entries", scope)) return true;
    }
    for (int i = 0; i < cfg->database.acl_ceiling_keys_count; i++)
        if (cfg->database.acl_ceiling_keys[i] && tsig_key_names_equal(cfg->database.acl_ceiling_keys[i], key)) {
            snprintf(where, wsz, "database acl-ceiling");
            return true;
        }
    return false;
}

/* The Error of a request is 0 (FORMERR: no TSIG Error is set), 16, 17, 18 or 22 (tsig_check_request_nolog() below), the words of dns_tsig_error_name() */
static const char *tsig_error_name(uint16_t error) {
    const char *n = dns_tsig_error_name(error);
    return n ? n : "FORMERR";
}

void tsig_check_request_nolog(const server_config_t *cfg, const char *view_name, const uint8_t *req, size_t req_len, tsig_request_t *t) {
    t->status = TSIG_REQ_NONE;
    t->parse_failed = false;
    t->error = 0;
    t->key = NULL;
    t->mac_len = 0;
    t->stripped_len = req_len;
    if (!req || req_len < DNS_HEADER_SIZE || (req[10] == 0 && req[11] == 0)) return;

    tsig_rr_t rr;
    int pr = tsig_parse_rr(req, req_len, &rr);
    if (pr == 0) return;
    if (pr < 0) {
        t->status = TSIG_REQ_FORMERR;
        t->parse_failed = true;
    } else {
        t->stripped_len = rr.rr_offset;
        t->time_signed = rr.time_signed;
        t->fudge = rr.fudge;
        strlcpy(t->key_name, rr.key_name, sizeof(t->key_name));
        strlcpy(t->alg_name, rr.alg_name, sizeof(t->alg_name));
        /* RFC 8945 §5.2.1: 要求が名乗る鍵名とアルゴリズムで鍵を決める。知らなければ BADKEY */
        const struct evp_md_st *md = tsig_algorithm_evp_md(rr.alg_name);
        tsig_key_t *k = NULL;
        /* the view's own keys, then the global ones (a name is in one of them only: the configuration refuses a second key of a name) */
        tsig_key_t *lists[2] = { view_own_keys(cfg, view_name), cfg ? cfg->keys : NULL };
        for (int li = 0; li < 2 && !k && md; li++) {
            for (tsig_key_t *c = lists[li]; c; c = c->next) {
                if (tsig_key_names_equal(c->name, rr.key_name) &&
                    tsig_algorithm_evp_md(c->algorithm ? c->algorithm : "hmac-sha256") == md) {
                    k = c;
                    break;
                }
            }
        }
        if (!k) {
            t->status = TSIG_REQ_ERROR;
            t->error = 17;
        } else {
            tsig_verify_info_t info;
            int err = tsig_verify_packet_ex(req, req_len, k, NULL, 0, NULL, 0, false, t->mac, &t->mac_len, &info);
            if (err == 0 && info.truncated) {
                /* RFC 8945 §5.2.4: 切り詰めを設定する手段がないので、完全な長さより短い MAC は方針違反 */
                t->status = TSIG_REQ_ERROR;
                t->error = 22;
                t->key = k;
            } else if (err == 0) {
                t->status = TSIG_REQ_VALID;
                t->key = k;
            } else if (err == 18) {
                t->status = TSIG_REQ_ERROR;
                t->error = 18;
                t->key = k;          /* §5.2.3: BADTIME の応答は同じ鍵で署名する */
            } else if (err == 16 || err == 17) {
                t->status = TSIG_REQ_ERROR;
                t->error = (uint16_t)err;
                t->mac_len = 0;
            } else {
                t->status = TSIG_REQ_FORMERR;
                t->mac_len = 0;
            }
        }
    }
}

/* An unauthenticated client can send bad TSIGs as fast as it likes: the log line of one (client, key, error) is written once a second at most
 * (a small table of the last time each hash was logged; a collision only costs a line that would have been written), and the lines left out are
 * counted into the next one. */
#define TSIG_LOG_SLOTS 64
typedef struct {
    _Atomic uint64_t key;
    _Atomic int64_t sec;
} tsig_log_slot_t;
static tsig_log_slot_t g_tsig_log_slots[TSIG_LOG_SLOTS];
static _Atomic uint64_t g_tsig_log_suppressed;

void tsig_log_request_error(const tsig_request_t *t, const char *client_ip) {
    if (t->status != TSIG_REQ_ERROR && t->status != TSIG_REQ_FORMERR) return;
    const char *kname = t->status == TSIG_REQ_FORMERR ? "?" : t->key_name;
    unsigned err = t->status == TSIG_REQ_FORMERR ? 0 : t->error;
    uint64_t h = 14695981039346656037ULL;
    for (const char *p = client_ip ? client_ip : "?"; *p; p++) { h ^= (uint8_t)*p; h *= 1099511628211ULL; }
    h ^= 0xFF; h *= 1099511628211ULL;
    for (const char *p = kname; *p; p++) { h ^= (uint8_t)*p; h *= 1099511628211ULL; }
    h ^= err; h *= 1099511628211ULL;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t now = (int64_t)ts.tv_sec;
    tsig_log_slot_t *slot = &g_tsig_log_slots[h % TSIG_LOG_SLOTS];
    if (atomic_load_explicit(&slot->key, memory_order_relaxed) == h && atomic_load_explicit(&slot->sec, memory_order_relaxed) == now) {
        atomic_fetch_add_explicit(&g_tsig_log_suppressed, 1, memory_order_relaxed);
        return;
    }
    atomic_store_explicit(&slot->key, h, memory_order_relaxed);
    atomic_store_explicit(&slot->sec, now, memory_order_relaxed);
    uint64_t left_out = atomic_exchange_explicit(&g_tsig_log_suppressed, 0, memory_order_relaxed);
    /* RFC 8945 §5.2.1-§5.2.4: the server SHOULD log the error */
    syslog(LOG_INFO, "[TSIG] request from %s with key '%s': %s",
           client_ip ? client_ip : "?", kname, tsig_error_name(err));
    if (left_out) syslog(LOG_INFO, "[TSIG] %llu similar request error line(s) were left out (at most one per client, key and error a second)", (unsigned long long)left_out);
}

void tsig_check_request(const server_config_t *cfg, const char *view_name, const uint8_t *req, size_t req_len, const char *client_ip,
                        tsig_request_t *t) {
    tsig_check_request_nolog(cfg, view_name, req, req_len, t);
    tsig_log_request_error(t, client_ip);
    /* 0.7 M3, debug 3 (one line per signed message): the key name, the algorithm and the time values of the check, never the secret or a MAC.
     * An unsigned message (TSIG_REQ_NONE) costs nothing here, not even the atomic load. */
    if (t->status != TSIG_REQ_NONE && logev_wanted(LOGC_SECURITY, 3)) {
        char kn[300], an[64];
        logev_name_text(t->status == TSIG_REQ_FORMERR ? "?" : t->key_name, kn, sizeof(kn));
        logev_name_text(t->status == TSIG_REQ_FORMERR ? "?" : t->alg_name, an, sizeof(an));
        long long skew = t->status == TSIG_REQ_FORMERR ? 0 : (long long)time(NULL) - (long long)t->time_signed;
        logev_post(LOGC_SECURITY, 3, client_ip, 0, "[TSIG] key '%s' algorithm %s view '%s': %s (time signed %llu, fudge %u, our clock %+lld s)", kn, an,
                   view_name ? view_name : "", t->status == TSIG_REQ_VALID ? "verified" : t->status == TSIG_REQ_FORMERR ? "TSIG record cannot be parsed (FORMERR)" :
                   tsig_error_name(t->error), t->status == TSIG_REQ_FORMERR ? 0ULL : (unsigned long long)t->time_signed, t->status == TSIG_REQ_FORMERR ? 0u : (unsigned)t->fudge, skew);
    }
}

size_t tsig_response_reserve(const tsig_request_t *t) {
    if (!t || (t->status != TSIG_REQ_VALID && t->status != TSIG_REQ_ERROR)) return 0;
    /* BADKEY / BADSIG answers carry the key name and the algorithm of the request, not of a key the server has (tsig_finish_response() echoes them) */
    if (t->status == TSIG_REQ_ERROR && (t->error == 16 || t->error == 17))
        return tsig_rr_wire_size(t->key_name, t->alg_name, t->error);
    if (!t->key) return 0;
    return tsig_rr_wire_size(t->key->name, t->key->algorithm ? t->key->algorithm : "hmac-sha256",
                             t->status == TSIG_REQ_VALID ? 0 : t->error);
}

size_t tsig_response_wire_size(const tsig_request_t *t) {
    const size_t most = tsig_response_reserve(t);
    if (most == 0) return 0;
    if (t->status == TSIG_REQ_ERROR && (t->error == 16 || t->error == 17)) return most - EVP_MAX_MD_SIZE;    /* RFC 8945 §5.3.2: no MAC */
    const EVP_MD *md = tsig_algorithm_evp_md(t->key->algorithm ? t->key->algorithm : "hmac-sha256");
    return most - EVP_MAX_MD_SIZE + (md && t->key->secret_decoded_len > 0 ? (size_t)EVP_MD_size(md) : 0);
}

int tsig_finish_response(uint8_t *res, size_t res_len, size_t max_len, const tsig_request_t *t) {
    if (!t || t->status == TSIG_REQ_NONE || t->status == TSIG_REQ_FORMERR || res_len < DNS_HEADER_SIZE)
        return (int)res_len;
    uint16_t error = t->status == TSIG_REQ_VALID ? 0 : t->error;
    tsig_key_t echo;
    tsig_key_t *key = t->key;
    if (error == 16 || error == 17) {
        /* RFC 8945 §5.3.2: 鍵と MAC のエラーは無署名。鍵名とアルゴリズムは要求のものを写す */
        memset(&echo, 0, sizeof(echo));
        echo.name = (char *)t->key_name;
        echo.algorithm = (char *)t->alg_name;
        key = &echo;
    }
    if (!key) return -1;
    /* BADTIME: Time Signed と Fudge はクライアントの値 (§5.2.3) */
    tsig_sign_times_t times = { t->time_signed, t->fudge };
    const tsig_sign_times_t *tp = (error == 18) ? &times : NULL;
    for (int attempt = 0; attempt < 2; attempt++) {
        /* 応答の MAC は要求の MAC (検証できたときだけ) から計算する (§4.3.1、§5.3.2) */
        uint8_t mac[64];
        size_t mac_len = (error == 16 || error == 17) ? 0 : t->mac_len;
        if (mac_len > 0) memcpy(mac, t->mac, mac_len);
        size_t len = res_len;
        if (tsig_sign_packet_ex(res, &len, max_len, key, error, mac, &mac_len, NULL, 0, false, tp) == 0)
            return (int)len;
        if (attempt == 1) break;
        /* RFC 8945 §5.3: TSIG が入らなければ、質問と TSIG だけ、TC=1、RCODE 0 (NOERROR) の応答にする。エラー応答 (BADTIME など、RCODE 9 NOTAUTH)
         * の TSIG が入らない場合も同じ: §5.3 の文言は区別しておらず、RCODE 0 のまま TSIG の Error フィールドで誤りを伝える (§5.2.3) */
        uint16_t qdcount = (res[4] << 8) | res[5];
        size_t q_end = DNS_HEADER_SIZE;
        for (uint16_t i = 0; i < qdcount; i++) {
            size_t next;
            if (skip_wire_name(res, res_len, q_end, &next) != 0 || next + 4 > res_len) return -1;
            q_end = next + 4;
        }
        res[2] |= 0x02;
        res[3] &= 0xF0;
        res[6] = 0; res[7] = 0; res[8] = 0; res[9] = 0; res[10] = 0; res[11] = 0;
        res_len = q_end;
    }
    return -1;
}

/* ---- BIND address match lists (dns_tsig_acl.h) ---- */

aml_t *aml_new(void) {
    aml_t *l = calloc(1, sizeof(*l));
    if (l) atomic_init(&l->refs, 1);
    return l;
}

bool aml_push(aml_t *l, const aml_elem_t *e) {
    if (l->count == l->cap) {
        int ncap = l->cap ? l->cap * 2 : 4;
        aml_elem_t *n = realloc(l->elems, (size_t)ncap * sizeof(*n));
        if (!n) return false;
        l->elems = n;
        l->cap = ncap;
    }
    l->elems[l->count++] = *e;
    return true;
}

aml_t *aml_ref(aml_t *l) {
    if (l) atomic_fetch_add_explicit(&l->refs, 1, memory_order_relaxed);
    return l;
}

void aml_unref(aml_t *l) {
    if (!l) return;
    if (atomic_fetch_sub_explicit(&l->refs, 1, memory_order_acq_rel) != 1) return;
    for (int i = 0; i < l->count; i++) {
        free(l->elems[i].text);
        free(l->elems[i].loc);
        if (l->elems[i].kind == AML_E_LIST) aml_unref(l->elems[i].u.list);
    }
    free(l->elems);
    free(l);
}

bool aml_subject_from_ip(aml_subject_t *s, uint8_t buf[16], const char *ip, const char *key) {
    s->key = key;
    s->addr = NULL;
    s->family = 0;
    if (!ip) return false;
    const int fam = ip_text_parse(ip, buf);
    if (fam == 0) return false;
    s->family = fam;
    s->addr = buf;
    return true;
}

void aml_subject_from_sockaddr(aml_subject_t *s, const void *sa, const char *key) {
    s->key = key;
    s->addr = NULL;
    s->family = 0;
    if (!sa) return;
    const struct sockaddr *p = (const struct sockaddr *)sa;
    if (p->sa_family == AF_INET) {
        s->family = AF_INET;
        s->addr = (const uint8_t *)&((const struct sockaddr_in *)sa)->sin_addr;
    } else if (p->sa_family == AF_INET6) {
        s->family = AF_INET6;
        s->addr = ((const struct sockaddr_in6 *)sa)->sin6_addr.s6_addr;
    }
}

struct aml_iface_set {
    size_t n;
    aml_iface_t v[];
};
static _Atomic(const struct aml_iface_set *) g_aml_ifaces;

size_t aml_collect_interfaces(aml_iface_t *out, size_t max) {
    struct ifaddrs *ifa = NULL, *p;
    size_t n = 0;
    if (getifaddrs(&ifa) != 0) return 0;
    for (p = ifa; p && n < max; p = p->ifa_next) {
        if (!p->ifa_addr || !(p->ifa_flags & IFF_UP)) continue;
        aml_iface_t *e = &out[n];
        memset(e, 0, sizeof(*e));
        if (p->ifa_addr->sa_family == AF_INET) {
            e->family = AF_INET;
            memcpy(e->addr, &((struct sockaddr_in *)(void *)p->ifa_addr)->sin_addr, 4);
            memset(e->mask, 0xff, 4);
            if (p->ifa_netmask) memcpy(e->mask, &((struct sockaddr_in *)(void *)p->ifa_netmask)->sin_addr, 4);
        } else if (p->ifa_addr->sa_family == AF_INET6) {
            e->family = AF_INET6;
            memcpy(e->addr, ((struct sockaddr_in6 *)(void *)p->ifa_addr)->sin6_addr.s6_addr, 16);
            memset(e->mask, 0xff, 16);
            if (p->ifa_netmask) memcpy(e->mask, ((struct sockaddr_in6 *)(void *)p->ifa_netmask)->sin6_addr.s6_addr, 16);
            /* KAME embeds the scope in bytes 2-3 of a link-local address; a client's address carries none */
            if (e->addr[0] == 0xfe && (e->addr[1] & 0xc0) == 0x80) e->addr[2] = e->addr[3] = 0;
        } else {
            continue;
        }
        n++;
    }
    freeifaddrs(ifa);
    return n;
}

void aml_set_interfaces(const aml_iface_t *v, size_t n) {
    struct aml_iface_set *s = malloc(sizeof(*s) + n * sizeof(aml_iface_t));
    if (!s) return;
    s->n = n;
    if (n) memcpy(s->v, v, n * sizeof(aml_iface_t));
    atomic_store_explicit(&g_aml_ifaces, s, memory_order_release);   /* the previous table is not freed: readers may hold it */
}

size_t aml_get_interfaces(const aml_iface_t **v) {
    const struct aml_iface_set *s = atomic_load_explicit(&g_aml_ifaces, memory_order_acquire);
    if (!s) {
        *v = NULL;
        return 0;
    }
    *v = s->v;
    return s->n;
}

/* The table grows until getifaddrs() fits (a jail or a router can have many more than 256 addresses, and an address that is missing
 * makes localhost / localnets deny a client that is on the host).  An allocation failure or the 1 Mi entries stop it; the entries
 * collected so far are used then. */
#define AML_IFACE_MAX_ENTRIES (1u << 20)
void aml_init_interfaces(void) {
    size_t cap = 256, n = 0;
    aml_iface_t *tmp = NULL;
    for (;;) {
        aml_iface_t *grown = realloc(tmp, cap * sizeof(*tmp));
        if (!grown) break;
        tmp = grown;
        n = aml_collect_interfaces(tmp, cap);
        if (n < cap || cap >= AML_IFACE_MAX_ENTRIES) break;      /* everything fitted */
        cap *= 2;
    }
    if (tmp) aml_set_interfaces(tmp, n);
    free(tmp);
}

static bool aml_iface_match(const aml_subject_t *s, bool nets) {
    const aml_iface_t *v;
    size_t n = aml_get_interfaces(&v);
    if (!s->addr) return false;
    size_t len = s->family == AF_INET ? 4 : 16;
    for (size_t i = 0; i < n; i++) {
        if (v[i].family != s->family) continue;
        bool eq = true;
        for (size_t k = 0; k < len && eq; k++) {
            uint8_t m = nets ? v[i].mask[k] : 0xff;
            if ((s->addr[k] & m) != (v[i].addr[k] & m)) eq = false;
        }
        if (eq) return true;
    }
    return false;
}

static int aml_match_depth(const aml_t *l, const aml_subject_t *s, int depth) {
    if (!l || depth > AML_MAX_DEPTH) return 0;
    for (int i = 0; i < l->count; i++) {
        const aml_elem_t *e = &l->elems[i];
        bool m = false;
        switch (e->kind) {
        case AML_E_ANY:
            m = true;
            break;
        case AML_E_NET:
            m = s->addr && cidr_entry_match(&e->u.net, s->family, s->addr);
            break;
        case AML_E_KEY:
            m = s->key && e->text && tsig_key_names_equal(s->key, e->text);
            break;
        case AML_E_LIST:
            /* a negative match inside a nested list is "no match" (BIND, lib/dns/acl.c dns_aclelement_match()): `!{ !a; any; }` is not a surprise positive for a */
            m = aml_match_depth(e->u.list, s, depth + 1) > 0;
            break;
        case AML_E_LOCALHOST:
            m = aml_iface_match(s, false);
            break;
        case AML_E_LOCALNETS:
            m = aml_iface_match(s, true);
            break;
        default:   /* a name that was never resolved: nothing */
            break;
        }
        if (m) return e->neg ? -1 : 1;
    }
    return 0;
}

int aml_match(const aml_t *l, const aml_subject_t *s) {
    return aml_match_depth(l, s, 0);
}

bool aml_allows(const aml_t *l, const aml_subject_t *s) {
    return aml_match_depth(l, s, 0) > 0;
}

bool aml_allows_addr(const aml_t *l, const aml_subject_t *s) {
    aml_subject_t a = *s;
    a.key = NULL;
    return aml_match_depth(l, &a, 0) > 0;
}

bool aml_allows_ip(const aml_t *l, const char *ip, const char *key) {
    /* a list that starts with `any` (or `!any`) is decided by it, whatever the address (aml_match_depth(): the first element that matches) */
    if (l && l->count > 0 && l->elems[0].kind == AML_E_ANY) return !l->elems[0].neg;
    aml_subject_t s;
    uint8_t b[16];
    (void)aml_subject_from_ip(&s, b, ip, key);   /* an address that does not parse leaves the subject without one: only `any` and key elements match */
    return aml_match_depth(l, &s, 0) > 0;
}

/* Does the list match every request that is signed with the key, from whatever address?  (false where that is not plain) */
static bool aml_matches_all(const aml_t *l, const char *key, int depth) {
    if (!l || depth > AML_MAX_DEPTH) return false;
    for (int i = 0; i < l->count; i++) {
        const aml_elem_t *e = &l->elems[i];
        if (e->kind == AML_E_KEY && !tsig_key_names_equal(key, e->text)) continue;
        if (e->neg || e->kind == AML_E_ANY || e->kind == AML_E_KEY) return !e->neg;
        if (e->kind == AML_E_LIST && aml_matches_all(e->u.list, key, depth + 1)) return true;
    }
    return false;
}

/* aml_match_depth() for the key: what lets an address in is passed over, and what refuses everybody, or everybody with this key (`none`, `!{ any; }`, `!{ !key other; any; }`, the prefix 0 of both families), is not: the list
 * never comes to a key behind it */
static int aml_key_match_depth(const aml_t *l, const char *key, int depth) {
    bool no4 = false, no6 = false;
    if (!l || depth > AML_MAX_DEPTH) return 0;
    for (int i = 0; i < l->count; i++) {
        const aml_elem_t *e = &l->elems[i];
        if (e->kind == AML_E_KEY && tsig_key_names_equal(key, e->text)) return e->neg ? -1 : 1;
        if (e->kind == AML_E_LIST && !e->neg && aml_key_match_depth(e->u.list, key, depth + 1) > 0) return 1;
        if (e->kind == AML_E_NET && e->neg && e->u.net.prefix == 0) *(e->u.net.family == AF_INET ? &no4 : &no6) = true;
        if (e->neg && (e->kind == AML_E_ANY || (no4 && no6) || (e->kind == AML_E_LIST && aml_matches_all(e->u.list, key, depth + 1)))) return -1;
    }
    return 0;
}

bool aml_key_named(const aml_t *l, const char *key) { return key && aml_key_match_depth(l, key, 0) > 0; }

bool aml_key_asked(const aml_t *l, const aml_subject_t *s) {
    aml_subject_t u = *s;
    u.key = NULL;
    return aml_key_named(l, s->key) || (s->key && aml_allows(l, s) && !aml_allows(l, &u));
}

/* key NULL: does the list let some address in without a key?  Else: is there an address that it lets in with this key alone (aml_key_asked())?  The list is evaluated with the addresses at which its answer can change: the lowest of each
 * family, and for every network in it (and for localhost / localnets those of the interfaces) the first address and the one behind the last.  Between
 * two of these the same elements match, so no other address needs a look.  root is the whole list, l the part whose networks are tried. */
static bool aml_net_admits(const aml_t *root, const char *key, int family, const uint8_t *addr, const uint8_t *mask) {
    const int len = family == AF_INET ? 4 : 16;
    uint8_t a[16];
    const aml_subject_t s = { .family = family, .addr = a, .key = key };
    for (int i = 0; i < len; i++) a[i] = addr[i] & mask[i];
    if (aml_allows(root, &s) && (!key || aml_key_asked(root, &s))) return true;
    int i = len - 1;
    for (int k = 0; k < len; k++) a[k] = addr[k] | (uint8_t)~mask[k];
    while (i >= 0 && ++a[i] == 0) i--;
    return i >= 0 && (aml_allows(root, &s) && (!key || aml_key_asked(root, &s)));   /* (i < 0: the network ends with the last address of the family) */
}

static bool aml_addr_admits(const aml_t *root, const char *key, const aml_t *l, int depth) {
    static const uint8_t zero[16];
    if (!l || depth > AML_MAX_DEPTH) return false;
    if (depth == 0 && (aml_net_admits(root, key, AF_INET, zero, zero) || aml_net_admits(root, key, AF_INET6, zero, zero))) return true;
    for (int i = 0; i < l->count; i++) {
        const aml_elem_t *e = &l->elems[i];
        if (e->kind == AML_E_NET && (e->u.net.family == AF_INET || e->u.net.family == AF_INET6) &&
            aml_net_admits(root, key, e->u.net.family, e->u.net.addr, e->u.net.mask)) return true;
        if (e->kind == AML_E_LIST && aml_addr_admits(root, key, e->u.list, depth + 1)) return true;
        if (e->kind == AML_E_LOCALHOST || e->kind == AML_E_LOCALNETS) {
            uint8_t all[16];
            const aml_iface_t *ifs;
            const size_t n = aml_get_interfaces(&ifs);
            memset(all, 0xff, sizeof(all));
            for (size_t k = 0; k < n; k++)
                if (aml_net_admits(root, key, ifs[k].family, ifs[k].addr, e->kind == AML_E_LOCALHOST ? all : ifs[k].mask)) return true;
        }
    }
    return false;
}

bool aml_admits_unsigned(const aml_t *l) { return aml_addr_admits(l, NULL, l, 0); }

bool aml_takes_key(const aml_t *l, const char *key_name) { return aml_addr_admits(l, key_name, l, 0); }

static bool aml_lists_key_d(const aml_t *root, const aml_t *l, int depth) {
    if (!l || depth > AML_MAX_DEPTH) return false;
    for (int i = 0; i < l->count; i++) {
        const aml_elem_t *e = &l->elems[i];
        if (e->kind == AML_E_KEY && aml_takes_key(root, e->text)) return true;
        if (e->kind == AML_E_LIST && aml_lists_key_d(root, e->u.list, depth + 1)) return true;
    }
    return false;
}

bool aml_lists_key(const aml_t *l) { return aml_lists_key_d(l, l, 0); }

static aml_t *acl_set_get(const acl_set_t *s, int which) {
    switch (which) {
    case AML_ACL_QUERY: return s->query;
    case AML_ACL_QUERY_ON: return s->query_on;
    case AML_ACL_TRANSFER: return s->transfer;
    case AML_ACL_UPDATE: return s->update;
    default: return s->notify;
    }
}

/* The levels whose statements apply to a zone reached through the view view_name, in the order they are looked at:
 *   ss  the in-view zone's own (in-view-settings view; the zone is shared with this view from an earlier one), else NULL
 *   zs  the zone's
 *   vs  the view's: the view the request came through; for a shared zone with in-view-settings owner, the view that owns the zone
 *       (BIND: the zone object of the owner view carries its settings)
 *   options' follow.
 * `zone` is the configuration of the zone that holds the data (the owner's); view_name is the view the client was matched to. */
typedef struct {
    const acl_set_t *ss, *zs, *vs;
    bool db;                                 /* a zone of the database */
} acl_chain_t;

static void acl_chain_of(const server_config_t *cfg, const zone_config_t *zone, const char *view_name, acl_chain_t *ch) {
    ch->ss = NULL;
    ch->zs = &zext(zone)->acl;
    ch->vs = NULL;
    ch->db = zone && zone->db != ZONE_DB_NOT;
    if (!cfg || !view_name || !view_name[0]) return;
    const view_config_t *v = NULL;
    for (v = cfg->views; v; v = v->next)
        if (strcasecmp(v->name, view_name) == 0) break;
    if (!v) return;
    ch->vs = &v->acl;
    if (!v->in_view_zones || !zone || !zone->domain) return;     /* most views share nothing */
    const zone_config_t *stub = view_find_in_view(v, zone->domain);
    if (!stub || !stub->ext || !stub->ext->iv) return;
    if (config_in_view_mode(cfg, v, stub->ext->iv) == IVS_VIEW) {
        ch->ss = &stub->ext->acl;
    } else {
        ch->vs = NULL;
        for (const view_config_t *ov = cfg->views; ov; ov = ov->next)
            if (stub->ext->iv->view && strcasecmp(ov->name, stub->ext->iv->view) == 0) { ch->vs = &ov->acl; break; }
    }
}

/* stub, else zone, else view, else options (BIND 9.20 ARM: the lower level "overrides" the higher one).  Who may transfer or change a zone of the database is said by its settings alone, within acl-ceiling:
 * one without a list there refuses everybody, whether it has other settings or none at all */
static const acl_set_t *acl_pick_set(const server_config_t *cfg, const acl_chain_t *ch, int which) {
    if (ch->ss && acl_set_get(ch->ss, which)) return ch->ss;
    if (acl_set_get(ch->zs, which)) return ch->zs;
    if (ch->db && (which == AML_ACL_TRANSFER || which == AML_ACL_UPDATE)) return NULL;
    if (ch->vs && acl_set_get(ch->vs, which)) return ch->vs;
    return cfg && acl_set_get(&cfg->acl, which) ? &cfg->acl : NULL;
}

static const aml_t *acl_pick(const server_config_t *cfg, const acl_chain_t *ch, int which) {
    const acl_set_t *const s = acl_pick_set(cfg, ch, which);
    return s ? acl_set_get(s, which) : NULL;
}

const aml_t *config_acl_for(const server_config_t *cfg, const zone_config_t *zone, const char *view_name, int which) {
    acl_chain_t ch;
    acl_chain_of(cfg, zone, view_name, &ch);
    return acl_pick(cfg, &ch, which);
}

const aml_t *config_transfer_acl_for(const server_config_t *cfg, const zone_config_t *zone, const char *view_name, xfr_only_t *only) {
    acl_chain_t ch;
    acl_chain_of(cfg, zone, view_name, &ch);
    const acl_set_t *const s = acl_pick_set(cfg, &ch, AML_ACL_TRANSFER);
    *only = s ? s->transfer_only : (xfr_only_t){ 0, XFR_OVER_ANY };
    return s ? s->transfer : NULL;
}

/* Does the in-view zone's own statement `which` apply (the zone is shared with view_name and in-view-settings view is in force, and the
 * stub writes the statement)?  Then a flat list of the owner zone does not decide. */
const aml_t *config_acl_in_view_own(const server_config_t *cfg, const zone_config_t *zone, const char *view_name, int which, xfr_only_t *only) {
    acl_chain_t ch;
    acl_chain_of(cfg, zone, view_name, &ch);
    const aml_t *const l = ch.ss ? acl_set_get(ch.ss, which) : NULL;
    if (l && only) *only = ch.ss->transfer_only;
    return l;
}

char *config_transfer_zone_key(const server_config_t *cfg, const zone_config_t *zone, const char *view_name) {
    const zone_ext_t *const x = zext(zone);
    if (!x->tsig_key || x->db_acl_ceiling) return NULL;
    const aml_t *const own = config_acl_in_view_own(cfg, zone, view_name, AML_ACL_TRANSFER, NULL);
    if (!own) return x->rx_allow_transfer ? NULL : x->tsig_key;
    return own->has_addr && (x->transfer_acl_match != ACL_MATCH_ANY || x->rx_transfer_match) ? x->tsig_key : NULL;
}

/* transfer-acl-match / update-acl-match `any` with the list of an in-view zone: they look at its addresses and its keys apart, and the key that a negated element refuses would come in by its address.  (A configuration
 * error for the list of the zone, its view or options; the zone behind an in-view one can be found at run time only.)  other: the `any` belongs to another list, that of a zone of the database or one that came from the primary */
static int in_view_match(int mode, const aml_t *own, bool other) { return mode == ACL_MATCH_ANY && own && (own->has_neg_key || other) ? ACL_MATCH_DEFAULT : mode; }

int config_transfer_match(const server_config_t *cfg, const zone_config_t *zone, const char *view_name) {
    const zone_ext_t *const x = zext(zone);
    return in_view_match(x->transfer_acl_match, config_acl_in_view_own(cfg, zone, view_name, AML_ACL_TRANSFER, NULL), x->rx_transfer_match || x->db_acl_ceiling);
}

bool query_acl_permits_sa(const server_config_t *cfg, const zone_config_t *zone, const char *view_name, const char *client_ip,
                          const void *client_sa, const char *key, const void *local) {
    if (!cfg || !cfg_acl_query_active(cfg)) return true;
    acl_chain_t ch;
    acl_chain_of(cfg, zone, view_name, &ch);                                   /* one walk over the views for both statements */
    const aml_t *q = acl_pick(cfg, &ch, AML_ACL_QUERY);
    const aml_t *qo = acl_pick(cfg, &ch, AML_ACL_QUERY_ON);
    if (!q && !qo) return true;
    if (q) {
        aml_subject_t s;
        uint8_t b[16];
        if (client_sa) {   /* the transport has the address in binary: no text to parse on the query path */
            aml_subject_from_sockaddr(&s, client_sa, key);
            if (!s.addr) return false;
        } else if (!aml_subject_from_ip(&s, b, client_ip, key)) {
            return false;
        }
        if (aml_match(q, &s) <= 0) return false;
    }
    if (qo) {
        /* ARM allow-query-on: "A query must be allowed by both ACLs, or it is refused." */
        aml_subject_t d;
        aml_subject_from_sockaddr(&d, local, key);
        if (aml_match(qo, &d) <= 0) return false;
    }
    return true;
}

bool query_acl_permits(const server_config_t *cfg, const zone_config_t *zone, const char *view_name, const char *client_ip,
                       const char *key, const void *local) {
    return query_acl_permits_sa(cfg, zone, view_name, client_ip, NULL, key, local);
}

bool zone_notify_acl_allows(const server_config_t *cfg, const zone_config_t *zone, const char *view_name, const char *client_ip,
                            const char *key_name) {
    const aml_t *l = config_acl_for(cfg, zone, view_name, AML_ACL_NOTIFY);
    aml_subject_t s;
    uint8_t b[16];
    if (!l || !aml_subject_from_ip(&s, b, client_ip, key_name)) return false;
    return aml_allows(l, &s);
}

/* (0.7 M3) what decided, for the debug 1 line of zone_transfer_acl_allows_in_view() */
static bool transfer_list_decide(int mode, const char *zk, const aml_t *l, const aml_subject_t *s, const char *key_name, const char **why);
static const char k_db_none[] = "the settings of this database zone, which have no allow-transfer (ALLOW-AXFR-FROM, TSIG-ALLOW-AXFR, a profile): those of options and view are not for it";
static bool transfer_acl_decide(const server_config_t *cfg, const zone_config_t *zcfg, const char *view_name, const char *client_ip,
                                const char *key_name, const xfr_via_t *via, const char **why) {
    const zone_ext_t *x = zext(zcfg);
    /* the flat lists of a database zone, of settings received from a primary and of a zone built by hand are evaluated as before */
    /* (a list of the in-view zone itself, in-view-settings view, decides before any of them) */
    bool flat_own = (x->allow_transfer_count > 0 || x->tsig_keys_count > 0) && !x->acl.transfer;
    if (!config_acl_in_view_own(cfg, zcfg, view_name, AML_ACL_TRANSFER, NULL) && (x->db_acl_ceiling || flat_own)) {
        *why = !x->db_acl_ceiling ? "the zone's own address and key lists" : flat_own ? "the zone's database ACL and the acl-ceiling" : k_db_none;
        return transfer_flat_decide(cfg, zcfg, client_ip, key_name, via, why);
    }
    if (zcfg->db == ZONE_DB_UNSEEN && !config_acl_in_view_own(cfg, zcfg, view_name, AML_ACL_TRANSFER, NULL)) {
        *why = "the acl-ceiling alone (the settings of the zone are not known yet)";      /* (whatever they allow is within it, and they are asked when they are here) */
        return ceiling_allows(cfg, client_ip, key_name);
    }
    xfr_only_t only;
    const aml_t *l = config_transfer_acl_for(cfg, zcfg, view_name, &only);
    if (!l && zcfg->db != ZONE_DB_NOT) {
        *why = k_db_none;
        return false;
    }
    aml_subject_t s;
    uint8_t b[16];
    *why = "a client address that cannot be parsed";
    if (!aml_subject_from_ip(&s, b, client_ip, key_name)) return false;
    if (!xfr_only_fits(&only, via)) {
        *why = "the port or transport of allow-transfer, which is not the one the request came by";
        return false;
    }
    const char *const zk = config_transfer_zone_key(cfg, zcfg, view_name);
    if (!transfer_list_decide(config_transfer_match(cfg, zcfg, view_name), zk, l, &s, key_name, why)) return false;
    if (xfr_tls_proved(&only, via, aml_key_asked(l, &s) || (zk && key_name && tsig_key_names_equal(key_name, zk)))) return true;
    *why = k_unproved;
    return false;
}

/* mode: config_transfer_match(), zk: config_transfer_zone_key() */
static bool transfer_list_decide(int mode, const char *zk, const aml_t *l, const aml_subject_t *subj, const char *key_name, const char **why) {
    const aml_subject_t s = *subj;
    /* the zone's tsig-key has always been a key that may transfer (a file zone), and with addresses in the list a request had to carry
     * one of the keys as well (address AND key).  That is not something BIND's lists say, so it is left as it was: the order of the
     * list decides who matches, and a zone that has a tsig-key and a list with addresses still needs a request signed with the
     * tsig-key or a key of the list; without addresses in the list the tsig-key is one more way in (not for the list of an in-view zone, where
     * config_transfer_zone_key() names no key then). */
    bool zk_signed = zk && key_name && tsig_key_names_equal(key_name, zk);

    if (mode == ACL_MATCH_DEFAULT) {
        int m = l ? aml_match(l, &s) : 0;
        *why = !l ? "no allow-transfer list" : m > 0 ? "a positive element of allow-transfer" : m < 0 ? "a negated element of allow-transfer"
                                                                                                    : "no element of allow-transfer matched";
        if (!zk) return m > 0;
        if (l && l->has_addr) {
            const bool signed_right = zk_signed || aml_key_asked(l, &s);
            if (m > 0 && !signed_right) *why = "allow-transfer with addresses and the zone's tsig-key: the request is not signed with one of the keys";
            return m > 0 && signed_right;
        }
        if (m <= 0 && zk_signed) *why = "the zone's tsig-key";
        return m > 0 || zk_signed;
    }
    bool has_acl = l && l->has_addr;
    bool has_keys = (l && l->has_live_key) || zk;
    bool acl_ok = has_acl && aml_allows_addr(l, &s);
    bool key_ok = zk_signed || (l && aml_key_asked(l, &s));
    *why = mode == ACL_MATCH_ANY ? "transfer-acl-match any (address or key)" : "transfer-acl-match all (address and key)";
    if (has_acl && has_keys) return mode == ACL_MATCH_ANY ? (acl_ok || key_ok) : (acl_ok && key_ok && aml_match(l, &s) >= 0);      /* (a key that the list refuses is not let in as the zone's tsig-key either) */
    if (has_acl) return acl_ok;
    if (has_keys) return key_ok;
    *why = "transfer-acl-match with neither addresses nor keys";
    return false;
}

bool zone_transfer_acl_allows_in_view(const server_config_t *cfg, const zone_config_t *zcfg, const char *view_name,
                                      const char *client_ip, const char *key_name, const xfr_via_t *via) {
    if (!zcfg || !client_ip) return false;
    const char *why = "";
    bool ok = transfer_acl_decide(cfg, zcfg, view_name, client_ip, key_name, via, &why);
    /* (a worker thread posts it into its ring; the key is a configured one, by name.  Info: the address may transfer, so this is the secondary, and its certificate or key is what its operator looks for) */
    logev_post(LOGC_XFER_OUT, why == k_unproved ? LOG_LVL_INFO : 1, client_ip, 0, "transfer of '%s' (view '%s')%s: %s by %s%s%s", zcfg->domain ? zcfg->domain : "", view_name ? view_name : "",
               via->transport == XFR_OVER_TLS ? " over TLS" : "", ok ? "allowed" : "refused", why, key_name ? ", request signed with key " : ", unsigned request", key_name ? key_name : "");
    return ok;
}

/* ---- the rules for the transfers of a zone, as a number (zone_transfer_rules()) ---- */

static uint64_t rules_data(const void *p, size_t n, uint64_t h) { return zone_build_hash_data(p, n, h); }
static uint64_t rules_text(const char *t, uint64_t h) { return t ? rules_data(t, strlen(t) + 1, h) : rules_data("", 0, h); }
static uint64_t rules_num(uint64_t v, uint64_t h) { return rules_data(&v, sizeof(v), h); }

/* The key of this name as the view sees it: its secret counts too, who has the new one is let in */
static uint64_t rules_key(const server_config_t *cfg, const char *view_name, const char *name, uint64_t h) {
    const tsig_key_t *const k = name ? find_tsig_key_in_view(cfg, view_name, name) : NULL;
    h = rules_text(name, h);
    return k ? rules_data(k->secret_decoded, k->secret_decoded_len, rules_text(k->algorithm, h)) : rules_num(0, h);
}

static uint64_t rules_list(const server_config_t *cfg, const char *view_name, const aml_t *l, uint64_t h, int depth) {
    h = rules_num(l ? (uint64_t)l->count + 1 : 0, h);
    for (int i = 0; l && i < l->count && depth < AML_MAX_DEPTH; i++) {
        const aml_elem_t *const e = &l->elems[i];
        h = rules_num((uint64_t)e->kind << 1 | e->neg, h);
        if (e->kind == AML_E_KEY) h = rules_key(cfg, view_name, e->text, h);
        else if (e->kind == AML_E_LIST) h = rules_list(cfg, view_name, e->u.list, h, depth + 1);
        else if (e->kind == AML_E_NET) h = rules_data(e->u.net.addr, sizeof(e->u.net.addr), rules_num((uint64_t)e->u.net.is_any << 32 | (uint64_t)(e->u.net.family == AF_INET6) << 8 | e->u.net.prefix, h));
    }
    return h;
}

static uint64_t rules_flat(char **list, int n, uint64_t h) {
    h = rules_num((uint64_t)n, h);
    for (int i = 0; i < n; i++) h = rules_text(list[i], h);
    return h;
}

/* everything that transfer_acl_decide() looks at for a request that comes through this view */
static uint64_t rules_in_view(const server_config_t *cfg, const zone_config_t *zcfg, const char *view_name, uint64_t h) {
    const zone_ext_t *const x = zext(zcfg);
    xfr_only_t only = { 0, 0 };
    h = rules_num(config_acl_in_view_own(cfg, zcfg, view_name, AML_ACL_TRANSFER, NULL) != NULL, h);
    h = rules_num((uint64_t)x->db_acl_ceiling << 1 | (x->acl.transfer != NULL), rules_num(zcfg->db, h));
    h = rules_flat(x->allow_transfer, x->allow_transfer_count, h);
    h = rules_num((uint64_t)x->tsig_keys_count, h);
    for (int i = 0; i < x->tsig_keys_count; i++) h = rules_key(cfg, view_name, x->tsig_keys[i], h);
    h = rules_num((uint64_t)x->allow_transfer_only.port << 8 | x->allow_transfer_only.transport, rules_num(x->transfer_acl_match, h));
    if (x->db_acl_ceiling || zcfg->db == ZONE_DB_UNSEEN) {
        const database_config_t *const d = &cfg->database;
        h = rules_flat(d->acl_ceiling, d->acl_ceiling_count, rules_num(d->acl_ceiling_match, h));
        h = rules_num((uint64_t)d->acl_ceiling_keys_count, h);
        for (int i = 0; i < d->acl_ceiling_keys_count; i++) h = rules_key(cfg, view_name, d->acl_ceiling_keys[i], h);
    }
    h = rules_list(cfg, view_name, config_transfer_acl_for(cfg, zcfg, view_name, &only), h, 0);
    h = rules_num((uint64_t)only.port << 8 | only.transport, rules_num((uint64_t)config_transfer_match(cfg, zcfg, view_name), h));
    return rules_key(cfg, view_name, config_transfer_zone_key(cfg, zcfg, view_name), h);
}

uint64_t zone_transfer_rules(const server_config_t *cfg, const zone_config_t *zcfg, const char *domain, const char *owner_view) {
    if (!cfg || !zcfg) return 1;
    uint64_t h = 0, clients = 0;
    bool any = false;
    for (const view_config_t *v = cfg->views; v; v = v->next) {
        /* who comes to a view: its own lists, and those of the views before it, which take their clients first */
        clients = rules_flat(v->match_clients, v->match_clients_count, rules_list(cfg, v->name, v->acl.match_dst, rules_list(cfg, v->name, v->acl.match, clients, 0), 0));
        const bool own = v->name && owner_view && strcasecmp(v->name, owner_view) == 0;
        const zone_config_t *const stub = own ? NULL : view_find_in_view(v, domain);
        if (!own && !(stub && stub->ext->iv->view && owner_view && strcasecmp(stub->ext->iv->view, owner_view) == 0)) continue;
        h = rules_in_view(cfg, zcfg, v->name, rules_num(clients, rules_text(v->name, h)));
        any = true;
    }
    if (!any) h = rules_in_view(cfg, zcfg, owner_view, h);
    return h > 1 ? h : 2;
}

bool zone_update_acl_allows_in_view(const server_config_t *cfg, const zone_config_t *zcfg, const char *view_name,
                                    const char *client_ip, const char *key_name) {
    if (!zcfg || !client_ip) return false;
    const zone_ext_t *x = zext(zcfg);
    bool flat_own = x->allow_update_count > 0 && !x->acl.update;
    if (!config_acl_in_view_own(cfg, zcfg, view_name, AML_ACL_UPDATE, NULL) && (x->db_acl_ceiling || flat_own)) return zone_update_acl_allows(cfg, zcfg, client_ip, key_name);
    if (zcfg->db == ZONE_DB_UNSEEN && !config_acl_in_view_own(cfg, zcfg, view_name, AML_ACL_UPDATE, NULL)) return ceiling_allows(cfg, client_ip, key_name);      /* (as for a transfer) */
    const aml_t *l = config_acl_for(cfg, zcfg, view_name, AML_ACL_UPDATE);
    if (!l) return false;
    aml_subject_t s;
    uint8_t b[16];
    if (!aml_subject_from_ip(&s, b, client_ip, key_name)) return false;
    const int mode = in_view_match(x->update_acl_match, l, x->db_acl_ceiling);
    if (mode == ACL_MATCH_DEFAULT) return aml_allows(l, &s);
    bool addr_ok = aml_allows_addr(l, &s);
    bool key_ok = aml_key_asked(l, &s);
    if (mode == ACL_MATCH_ALL) {   /* every kind of entry that is written must match */
        if (l->has_addr && l->has_live_key) return addr_ok && key_ok;
        return l->has_addr ? addr_ok : key_ok;
    }
    return addr_ok || key_ok;                     /* update-acl-match any: what allow-update always meant */
}
