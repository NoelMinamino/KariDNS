#include "dag_trace.h"
#include "dag_output_yaml.h"
#include "dag_trace_common.h"
#include "dag_transport.h"

typedef struct {
    const char *server;
    int port;
    bool is_system; /* @server ではなくシステムリゾルバを使う */
} ns_resolver_t;

/* NS 名のアドレス解決に使うリゾルバを決める。
 * BIND dig +trace は @server を最初の ". NS" 問い合わせにのみ使い、NS 名の解決は
 * システムリゾルバで行う。@198.41.0.4 のような権威専用サーバ (RA=0) に A/AAAA を
 * 再帰要求しても referral しか返らないため、その場合は dig と同じく getaddrinfo() で引く
 * (/etc/hosts も見る平文の問い合わせで、+tls や TSIG など行のオプションは使わない)。
 * @server が再帰応答する (RA=1) 場合は従来どおり @server (と -p) を使う。 */
static void choose_ns_resolver(ns_resolver_t *rsv, const char *eff_server, int port, bool server_ra) {
    rsv->server = eff_server;
    rsv->port = port;
    rsv->is_system = !server_ra;
}

/* The length of a name without the dot at its end ("a\." keeps its escaped dot, "." its only one) */
static int shown_len(const char *name) {
    const size_t len = strlen(name);
    return (int)(len > 1 ? dns_name_len_no_root(name, len) : len);
}

/* The addresses of a host name from the system (dag_host_addresses()): how many of them, at most cap, are in ips */
static int system_addresses(const char *name, int family, char ips[][64], int cap) {
    char clean[256];
    snprintf(clean, sizeof(clean), "%.*s", shown_len(name), name);
    struct addrinfo *res = NULL;
    int n = 0;
    if (dag_host_addresses(clean, NULL, family, &res) != 0) return 0;
    for (struct addrinfo *p = res; p && n < cap; p = p->ai_next) {
        if (p->ai_family == AF_INET) inet_ntop(AF_INET, &((struct sockaddr_in *)p->ai_addr)->sin_addr, ips[n++], 64);
        else if (p->ai_family == AF_INET6) inet_ntop(AF_INET6, &((struct sockaddr_in6 *)p->ai_addr)->sin6_addr, ips[n++], 64);
    }
    if (res) freeaddrinfo(res);
    return n;
}

/* a query for the server that was given: at every address of its name, one after the other, until one answers */
static ssize_t exchange_with_server(const char *server, int port, const query_opts_t *qo, const uint8_t *pkt, size_t pkt_len, uint8_t *resp, size_t resp_cap, int timeout_sec, bool use_tcp) {
    ssize_t n;
    dag_server_first_address();
    do n = do_dns_exchange_auto(server, port, qo, pkt, pkt_len, resp, resp_cap, timeout_sec, use_tcp);
    while ((n <= 0 || (qo->nofail && n >= 12 && (resp[3] & 0x0F) == 2)) && dag_server_next_address(server, qo->pref_family));   /* (+nofail: SERVFAIL is no answer) */
    return n;
}

static int resolve_ns_addr_type(const char *ns_name, uint16_t qtype, const ns_resolver_t *rsv,
                                const query_opts_t *base_qo, bool use_tcp,
                                char out[][64], char out_names[][256], int count, int out_cap) {
    query_opts_t resolve_qo = *base_qo;
    resolve_qo.rd_flag = true;
    uint8_t res_qbuf[512];
    uint8_t res_req_mac[64];
    size_t res_req_mac_len = 0;
    size_t res_qlen = build_and_sign_query(res_qbuf, sizeof(res_qbuf), ns_name, qtype, &resolve_qo, res_req_mac, &res_req_mac_len);
    if (res_qlen == 0) return count;
    uint8_t res_resp[4096];
    ssize_t res_n = exchange_with_server(rsv->server, rsv->port, &resolve_qo, res_qbuf, res_qlen, res_resp, sizeof(res_resp), resolve_qo.timeout_sec, use_tcp);
    if (res_n <= 12) return count;
    if (!trace_tsig_verified(resolve_qo.want_tsig, &resolve_qo.tsig_key, res_resp, (size_t)res_n, res_req_mac, res_req_mac_len, true))
        return count;   /* T1-M1: the addresses of a reply that does not verify are not used */
    int qd = (res_resp[4] << 8) | res_resp[5];
    int an = (res_resp[6] << 8) | res_resp[7];
    size_t roff = 12;
    for (int k = 0; k < qd; k++) {
        char *d;
        if (expand_wire_name(res_resp, res_n, roff, &roff, &g_dag_arena, &d) != 0) return count;
        roff += 4;
    }
    /* T1-L2: only the address records of the NS name itself, or of the name its CNAME chain in this answer leads to (RFC 1034
     * §3.6.2; a CNAME for an NS name is not allowed, RFC 2181 §10.3, but resolvers follow it).  Any other owner in the answer
     * section is not an address of this name. */
    char want[256];
    snprintf(want, sizeof(want), "%s", ns_name);
    for (int k = 0; k < an; k++) {
        dns_record_t rec; uint16_t type;
        if (parse_resource_record(res_resp, res_n, &roff, &g_dag_arena, &rec, &type) != 0) break;
        if (!rec.name || !trace_name_equal(rec.name, want)) continue;
        if (type == 5 /* CNAME */ && rec.rdata_count > 0) {
            snprintf(want, sizeof(want), "%s", rec.rdata[0]);
        } else if (type == qtype && rec.rdata_count > 0 && count < out_cap) {
            if (out_names) snprintf(out_names[count], 256, "%s", ns_name);
            snprintf(out[count++], 64, "%s", rec.rdata[0]);
        }
    }
    return count;
}

/* NS 名群の A/AAAA を解決して out に集める。解決できなかった NS 名は dig と同様に報告する。 */
static int resolve_ns_addresses(char names[][256], int name_count, const ns_resolver_t *rsv,
                                const query_opts_t *base_qo, bool use_tcp,
                                char out[][64], char out_names[][256], int out_cap, bool report) {
    int count = 0;
    for (int j = 0; j < name_count && count < out_cap; j++) {
        int before = count;
        if (rsv->is_system) {
            count += system_addresses(names[j], base_qo->pref_family, out + count, out_cap - count);
            for (int k = before; out_names && k < count; k++) snprintf(out_names[k], 256, "%s", names[j]);
        } else if (base_qo->pref_family == AF_UNSPEC || base_qo->pref_family == AF_INET) {
            count = resolve_ns_addr_type(names[j], 1 /* A */, rsv, base_qo, use_tcp, out, out_names, count, out_cap);
        }
        if (!rsv->is_system && count < out_cap && (base_qo->pref_family == AF_UNSPEC || base_qo->pref_family == AF_INET6)) {
            count = resolve_ns_addr_type(names[j], 28 /* AAAA */, rsv, base_qo, use_tcp, out, out_names, count, out_cap);
        }
        if (count == before && report) {
            const int nlen = shown_len(names[j]);
            if (rsv->is_system) printf(";; couldn't get address for '%.*s' from the system resolver\n", nlen, names[j]);
            else printf(";; couldn't get address for '%.*s' from %s#%d\n", nlen, names[j], rsv->server, rsv->port);
        }
    }
    return count;
}

/* ---- +trace +deflag: the servers of a referral with DELEG (draft-ietf-deleg-13 5.1.2) ---- */
#define TRACE_DELEG_QUERIES 12      /* DELEGPARAM names asked for in one hop, however they include each other (7.1) */
#define TRACE_DELEG_NAMES 16        /* server-names whose addresses are looked up in one hop: as many as name servers of a referral with NS */
typedef struct {
    const char *owner;              /* the delegated name: no server or DELEGPARAM name may be at or below it */
    const ns_resolver_t *rsv;
    const query_opts_t *qo;
    bool use_tcp, report;
    char (*out)[64], (*out_names)[256];
    int count, cap;
    char asked[TRACE_DELEG_QUERIES][256];
    int n_asked, n_names;
} trace_deleg_t;

static void trace_deleg_address(trace_deleg_t *t, int family, const uint8_t *addr) {
    char a[INET6_ADDRSTRLEN];
    if (t->qo->pref_family != AF_UNSPEC && t->qo->pref_family != family) return;
    if (t->count >= t->cap || !inet_ntop(family, addr, a, sizeof(a))) return;
    for (int i = 0; i < t->count; i++)
        if (strcmp(t->out[i], a) == 0) return;
    snprintf(t->out_names[t->count], 256, "%s", t->owner);
    snprintf(t->out[t->count++], 64, "%s", a);
}

static void trace_deleg_param(trace_deleg_t *t, const char *name);

/* one DELEG or DELEGPARAM record */
static void trace_deleg_record(trace_deleg_t *t, const char *type, const uint8_t *rd, size_t len) {
    const char *why = dns_deleg_check(rd, len);
    const unsigned bad = why ? 0 : dns_deleg_lint(rd, len, t->owner);
    size_t p = 0, vl;
    unsigned key;
    const uint8_t *v;
    for (; !why && dns_deleg_next(rd, len, &p, &key, &v, &vl);)
        for (size_t i = 0; key == 0 && i + 1 < vl; i += 2)
            if (((v[i] << 8) | v[i + 1]) > 4) why = "a key that this client does not know is mandatory";
    if (bad & DNS_DELEG_L_MANDATORY) why = "a mandatory key is missing";
    else if (bad & DNS_DELEG_L_COMBINATION) why = "server keys that may not be together";
    else if (bad & DNS_DELEG_L_BELOW) why = "it names a server below the delegation";
    if (why) {
        if (t->report) printf(";; a %s record is not used: %s\n", type, why);
        return;
    }
    for (p = 0; dns_deleg_next(rd, len, &p, &key, &v, &vl);) {
        for (size_t i = 0; key == 1 && i < vl; i += 4) trace_deleg_address(t, AF_INET, v + i);
        for (size_t i = 0; key == 2 && i < vl; i += 16) trace_deleg_address(t, AF_INET6, v + i);
        for (size_t i = 0, next; (key == 3 || key == 4) && i < vl; i = next) {
            char name[1][256];
            if (expand_wire_name_to_buffer(v, vl, i, &next, name[0], sizeof(name[0])) < 0) break;
            if (key == 4) {
                trace_deleg_param(t, name[0]);
                continue;
            }
            if (t->count == t->cap) return;
            if (t->n_names >= TRACE_DELEG_NAMES) {
                if (t->report && t->n_names++ == TRACE_DELEG_NAMES) printf(";; more than %d server-names, the others are not looked up\n", TRACE_DELEG_NAMES);
                return;
            }
            t->n_names++;
            char ips[16][64];
            const int n = resolve_ns_addresses(name, 1, t->rsv, t->qo, t->use_tcp, ips, NULL, 16, t->report);
            for (int k = 0; k < n && t->count < t->cap; k++) {
                bool seen = false;
                for (int j = 0; j < t->count; j++) seen = seen || strcmp(t->out[j], ips[k]) == 0;
                if (seen) continue;
                snprintf(t->out_names[t->count], 256, "%s", name[0]);
                snprintf(t->out[t->count++], 64, "%s", ips[k]);
            }
        }
    }
}

/* include-delegparam: the DELEGPARAM records of the name, from the resolver that finds the addresses of name servers (it follows a CNAME); each name once */
static void trace_deleg_param(trace_deleg_t *t, const char *name) {
    for (int i = 0; i < t->n_asked; i++)
        if (trace_name_equal(t->asked[i], name)) return;
    if (t->n_asked == TRACE_DELEG_QUERIES) {
        if (t->report) printf(";; more than %d DELEGPARAM names, '%.*s' is not asked for\n", TRACE_DELEG_QUERIES, shown_len(name), name);
        return;
    }
    snprintf(t->asked[t->n_asked++], sizeof(t->asked[0]), "%s", name);
    query_opts_t qo = *t->qo;
    qo.rd_flag = true;
    const char *server = t->rsv->is_system ? dag_system_resolver(qo.pref_family) : t->rsv->server;
    const int port = t->rsv->is_system ? 53 : t->rsv->port;
    uint8_t q[512], mac[64], *resp = malloc(65535);
    size_t mac_len = 0;
    const size_t qlen = resp ? build_and_sign_query(q, sizeof(q), name, DNS_TYPE_DELEGPARAM, &qo, mac, &mac_len) : 0;
    const ssize_t n = qlen ? exchange_with_server(server, port, &qo, q, qlen, resp, 65535, qo.timeout_sec, t->use_tcp) : 0;
    int used = 0;
    if (n > 12 && trace_tsig_verified(qo.want_tsig, &qo.tsig_key, resp, (size_t)n, mac, mac_len, true)) {
        size_t off = 12;
        const int qd = (resp[4] << 8) | resp[5], an = (resp[6] << 8) | resp[7];
        bool ok = true;
        for (int i = 0; ok && i < qd; i++) {
            char *d;
            ok = expand_wire_name(resp, (size_t)n, off, &off, &g_dag_arena, &d) == 0;
            off += 4;
        }
        for (int i = 0; ok && i < an; i++) {
            dns_record_t rec;
            uint16_t type;
            if (parse_resource_record(resp, (size_t)n, &off, &g_dag_arena, &rec, &type) != 0) break;
            if (type != DNS_TYPE_DELEGPARAM || !rec.generic_data) continue;
            used++;
            trace_deleg_record(t, "DELEGPARAM", rec.generic_data, rec.generic_len);
        }
    }
    if (!used && t->report) printf(";; no DELEGPARAM records of '%.*s' from %s#%d\n", shown_len(name), name, server, port);
    free(resp);
}

/* The DELEG records of the Authority section: true when it has some, and then *count servers are in out / out_names (NS is not looked at: draft-ietf-dnsop-delext-14 5.2) */
static bool trace_deleg_referral(const uint8_t *resp, size_t n, size_t off, int nscount, const ns_resolver_t *rsv, const query_opts_t *qo, bool use_tcp, bool report,
                                 char out[][64], char out_names[][256], int cap, int *count) {
    trace_deleg_t t = { .rsv = rsv, .qo = qo, .use_tcp = use_tcp, .report = report, .out = out, .out_names = out_names, .cap = cap };
    bool any = false;
    for (int i = 0; i < nscount; i++) {
        dns_record_t rec;
        uint16_t type;
        if (parse_resource_record(resp, n, &off, &g_dag_arena, &rec, &type) != 0) break;
        if (type != DNS_TYPE_DELEG || !rec.generic_data) continue;
        any = true;
        t.owner = rec.name;
        trace_deleg_record(&t, "DELEG", rec.generic_data, rec.generic_len);
    }
    *count = t.count;
    return any;
}

static int run_trace_query_impl(const char *qname, const char *server, const char *qtype_s, int port, bool use_tcp, bool force_udp, bool no_hexdump_query, bool no_hexdump_response, const query_opts_t *qo, const char *hex_payload, const display_opts_t *dopt) {
    bool eff_use_tcp = (!force_udp && use_tcp);
    const char *eff_server = server;
    display_opts_t trace_dopt = *dopt;
    trace_dopt.show_comments = false;
    trace_dopt.show_question = false;
    trace_dopt.show_stats = false;

    uint8_t *root_qbuf = malloc(65535);
    uint8_t *root_resp = malloc(65535);
    uint8_t *qbuf = malloc(65535);
    uint8_t *resp = malloc(65535);
    if (!root_qbuf || !root_resp || !qbuf || !resp) {
        fprintf(stderr, "Error: Failed to allocate memory for +trace buffers\n");
        free(root_qbuf);
        free(root_resp);
        free(qbuf);
        free(resp);
        return 1;
    }

    char current_qname[256];
    if (strlcpy(current_qname, qname, sizeof(current_qname)) >= sizeof(current_qname)) {
        fprintf(stderr, "Error: qname too long for +trace\n");
        free(root_qbuf);
        free(root_resp);
        free(qbuf);
        free(resp);
        return 1;
    }

    int ret = 0;

    char target_ips[32][64];
    char target_names[32][256]; /* target_ips[i] を持つ NS 名 (dig と同様に Received 行に表示する) */
    int target_count = 0;
    ns_resolver_t trace_rsv = { eff_server, port, false };

    query_opts_t root_qo = *qo;
    root_qo.rd_flag = true;
    uint8_t root_req_mac[64];
    size_t root_req_mac_len = 0;
    size_t root_qlen = build_and_sign_query(root_qbuf, 65535, ".", 2 /* NS */, &root_qo, root_req_mac, &root_req_mac_len);
    if (root_qlen == 0) {
        fprintf(stderr, "Error: Failed to construct root query for +trace\n");
        ret = 1;
        goto cleanup;
    }

    /* X-45: dig +trace starts with the same banner as a normal lookup (found in the live comparison) */
    dag_print_cmd_banner(qo, dopt, qname, qtype_s, eff_server, port, eff_use_tcp);

    if (!no_hexdump_query && !dopt->yaml) {
        printf("Query (%zd bytes):\n", root_qlen);
        hexdump(root_qbuf, root_qlen);
        printf("\n");
    }

    struct timespec start_ts, end_ts;
    clock_gettime(CLOCK_MONOTONIC, &start_ts);
    ssize_t root_n = exchange_with_server(eff_server, port, &root_qo, root_qbuf, root_qlen, root_resp, 65535, root_qo.timeout_sec, eff_use_tcp);
    clock_gettime(CLOCK_MONOTONIC, &end_ts);

    if (root_n <= 0) {
        if (dopt->yaml) {
            printf("- type: DIG_ERROR\n  message: |\n    no servers could be reached\n");
        } else {
            printf(";; connection timed out; no servers could be reached\n");
        }
        ret = 9;
        goto cleanup;
    }

    int dt_ms = timespec_diff_ms(&start_ts, &end_ts);
    trace_record_result(eff_server, root_n, root_resp, dt_ms, eff_use_tcp ? "TCP" : "UDP");
    if (!no_hexdump_response && !dopt->yaml) {
        printf("Response (%zd bytes):\n", root_n);
        hexdump(root_resp, (size_t)root_n);
        printf("\n");
    }

    if (root_n > 12) {
        bool root_signed_ok = trace_tsig_verified(root_qo.want_tsig, &root_qo.tsig_key, root_resp, (size_t)root_n,
                                                  root_req_mac, root_req_mac_len, true);
        if (dopt->yaml) {
            print_response_yaml(root_resp, root_n, eff_server, port, eff_use_tcp, dopt);
        } else {
            axfr_state_t dummy_axfr = {0};
            print_response(root_resp, root_n, &dummy_axfr, &trace_dopt);
            int dt_ms_root = timespec_diff_ms(&start_ts, &end_ts);
            /* dig: "from ADDR#PORT(@server に指定した名前)" */
            trace_print_received(root_n, g_last_server_ip[0] ? g_last_server_ip : eff_server, port, eff_server, dt_ms_root);
        }
        if (!root_signed_ok) {   /* T1-M1: the root NS of a reply that does not verify are not followed */
            if (!dopt->yaml) printf(";; TSIG verification failed, not following the referral; stopping trace.\n");
            ret = 0;
            goto cleanup;
        }

        size_t offset = 12;
        int r_qd = (root_resp[4] << 8) | root_resp[5];
        int r_an = (root_resp[6] << 8) | root_resp[7];
        int r_ns = (root_resp[8] << 8) | root_resp[9];
        int r_ar = (root_resp[10] << 8) | root_resp[11];
        for (int i = 0; i < r_qd; i++) {
            char *d;
            if (expand_wire_name(root_resp, root_n, offset, &offset, &g_dag_arena, &d) != 0) break;
            offset += 4;
        }

        char rns_names[32][256];
        char rns_owners[32][256];
        int rns_count = 0;
        trace_collect_rrs_by_type(root_resp, root_n, &offset, r_an, 2 /* NS */, rns_names, rns_owners, &rns_count, 32);
        trace_collect_rrs_by_type(root_resp, root_n, &offset, r_ns, 2 /* NS */, rns_names, rns_owners, &rns_count, 32);
        /* +noglue (default, BIND 9.20+ dig compatible): ADDITIONAL section is ignored and
         * nameserver addresses are resolved via the configured resolver below.
         * +glue: legacy behavior, use A/AAAA from ADDITIONAL first.
         * +glue=indomain: use only in-domain glue (BIND named 9.18.41/9.20.15+). */
        if (root_qo.use_glue) {
            target_count = trace_collect_glue(root_resp, root_n, &offset, r_ar, rns_names, rns_owners, rns_count,
                                        &root_qo, target_ips, target_names, target_count, 32, !dopt->yaml);
        }

        if (rns_count > 0) {
            /* @server が再帰応答しない (RA=0, 例: @198.41.0.4) 場合は dig と同様に
             * システムリゾルバで NS 名を解決する。 */
            ns_resolver_t rsv;
            choose_ns_resolver(&rsv, eff_server, port, (root_resp[3] & 0x80) != 0);
            if (target_count == 0) {
                target_count = resolve_ns_addresses(rns_names, rns_count, &rsv, &root_qo, eff_use_tcp,
                                                    target_ips, target_names, 32, !dopt->yaml);
            }
            trace_rsv = rsv;
        }
    }

    if (target_count == 0) {
        if (root_n > 12 && !dopt->yaml) {
            printf(";; No root nameserver addresses %s, stopping trace.\n",
                   root_qo.use_glue ? "found" : "resolved");
        }
        ret = 0;
        goto cleanup;
    }

    query_opts_t hop_qo = *qo;
    hop_qo.rd_flag = false;
    /* hop_qo: the queries built from names (the NS address lookups of a hop) keep the dig defaults; only the --hex exchange of a hop
     * takes its EDNS expectations from the packet (hex_qo) */
    query_opts_t hex_qo = hop_qo;
    if (hex_payload) dag_hex_query_opts(&hex_qo, hex_payload);

    for (int hop = 1; hop < 32 && target_count > 0; hop++) {
        reset_dag_arena();
        size_t qlen = 0;
        uint8_t hop_req_mac[64];
        size_t hop_req_mac_len = 0;
        if (hex_payload) {
            qlen = parse_hex_string(hex_payload, qbuf, 65535);
            if (qlen == 0 || qlen > 65535) {
                fprintf(stderr, "Error: Invalid, empty, or oversized hex payload (max 65535 bytes)\n");
                ret = 1;
                goto cleanup;
            }
        } else {
            int qtype_val = parse_qtype(qtype_s);
            if (qtype_val < 0) {
                ret = 1;
                goto cleanup;
            }
            qlen = build_and_sign_query(qbuf, 65535, current_qname, (uint16_t)qtype_val, &hex_qo, hop_req_mac, &hop_req_mac_len);
            if (qlen == 0) break;
        }

        ssize_t n = -1;
        int active_target_idx = 0;

        for (int ti = 0; ti < target_count; ti++) {
            if (!no_hexdump_query && !dopt->yaml) {
                printf("Query (%zd bytes):\n", qlen);
                hexdump(qbuf, qlen);
                printf("\n");
            }
            clock_gettime(CLOCK_MONOTONIC, &start_ts);
            n = do_dns_exchange_auto(target_ips[ti], port, &hex_qo, qbuf, qlen, resp, 65535, hex_qo.timeout_sec, eff_use_tcp);
            clock_gettime(CLOCK_MONOTONIC, &end_ts);
            if (n > 0) {
                active_target_idx = ti;
                break;
            }
            if (dopt->yaml) {
                printf("- type: DIG_ERROR\n  message: |\n    no servers could be reached\n");
            } else {
                printf(";; connection to %s#%d timed out; trying next server...\n", target_ips[ti], port);
            }
        }

        if (n <= 0) {
            if (dopt->yaml) {
                printf("- type: DIG_ERROR\n  message: |\n    no servers could be reached\n");
            } else {
                printf(";; no servers could be reached for hop %d\n", hop);
            }
            ret = 9;
            goto cleanup;
        }

        int dt_ms_hop = timespec_diff_ms(&start_ts, &end_ts);
        trace_record_result(target_ips[active_target_idx], n, resp, dt_ms_hop, eff_use_tcp ? "TCP" : "UDP");

        if (!no_hexdump_response && !dopt->yaml) {
            printf("Response (%zd bytes):\n", n);
            hexdump(resp, (size_t)n);
            printf("\n");
        }

        bool hop_signed_ok = n <= 12 ||
                             trace_tsig_verified(hex_qo.want_tsig, &hex_qo.tsig_key, resp, (size_t)n, hop_req_mac, hop_req_mac_len, true);

        if (dopt->yaml) {
            print_response_yaml(resp, n, target_ips[active_target_idx], port, eff_use_tcp, dopt);
        } else {
            axfr_state_t dummy_axfr = {0};
            print_response(resp, n, &dummy_axfr, &trace_dopt);
            trace_print_received(n, target_ips[active_target_idx], port, target_names[active_target_idx], dt_ms_hop);
        }

        if (!hop_signed_ok) {   /* T1-M1: nor the referral of a hop */
            if (!dopt->yaml) printf(";; TSIG verification failed, not following the referral; stopping trace.\n");
            break;
        }
        if (n < 12) break;
        int flags = (resp[2] << 8) | resp[3];
        int ancount = (resp[6] << 8) | resp[7];
        int nscount = (resp[8] << 8) | resp[9];
        int arcount = (resp[10] << 8) | resp[11];
        int rcode = flags & 0x0F;

        /* 回答 (CNAME を含む) またはエラーで終わる。BIND dig +trace と同様に CNAME の先は辿らない
         * (連鎖を辿るのは +trace2)。 */
        if (ancount > 0 || rcode != 0) break;

        if (nscount == 0) break;

        size_t offset = 12;
        int qdcount = (resp[4] << 8) | resp[5];
        for (int i = 0; i < qdcount; i++) {
            char *dummy;
            if (expand_wire_name(resp, n, offset, &offset, &g_dag_arena, &dummy) != 0) break;
            offset += 4;
        }

        int new_target_count = 0;
        char new_target_ips[16][64];
        char new_target_names[16][256];
        const bool deleg = hop_qo.delegation_ext && trace_deleg_referral(resp, (size_t)n, offset, nscount, &trace_rsv, &hop_qo, eff_use_tcp, !dopt->yaml,
                                                                         new_target_ips, new_target_names, 16, &new_target_count);
        if (deleg && new_target_count == 0) {
            if (!dopt->yaml) printf(";; No server addresses from the DELEG records, stopping trace.\n");
            break;
        }

        char ns_names[16][256];
        char ns_owners[16][256];
        int ns_count = 0;
        if (!deleg) trace_collect_rrs_by_type(resp, n, &offset, nscount, 2 /* NS */, ns_names, ns_owners, &ns_count, 16);
        /* X-45: an Authority section without NS (SOA, NSEC: a NODATA answer, or an RFC 9824 compact denial with
         * RCODE NOERROR) is not a referral: the trace ends here without a message, like dig */
        if (ns_count == 0 && !deleg) break;

        if (hop_qo.use_glue && !deleg) {
            new_target_count = trace_collect_glue(resp, n, &offset, arcount, ns_names, ns_owners, ns_count,
                                            &hop_qo, new_target_ips, new_target_names, 0, 16, !dopt->yaml);
        }

        if (new_target_count == 0 && ns_count > 0) {
            new_target_count = resolve_ns_addresses(ns_names, ns_count, &trace_rsv, &hop_qo, eff_use_tcp,
                                                    new_target_ips, new_target_names, 16, !dopt->yaml);
        }

        if (new_target_count == 0) {
            if (!dopt->yaml) {
                if (hop_qo.use_glue) {
                    printf(";; No glue found for next hop, stopping trace.\n");
                } else {
                    printf(";; No nameserver addresses resolved for next hop, stopping trace.\n");
                }
            }
            break;
        }

        target_count = new_target_count;
        _Static_assert(sizeof(target_ips[0]) == sizeof(new_target_ips[0]), "buffer size mismatch");
        for(int i=0; i<target_count; i++) {
            if (strlcpy(target_ips[i], new_target_ips[i], sizeof(target_ips[i])) >= sizeof(target_ips[i])) {
                fprintf(stderr, "warning: target IP truncated\n");
            }
            memcpy(target_names[i], new_target_names[i], sizeof(target_names[i]));
        }
    } // end hop loop

cleanup:
    free(root_qbuf);
    free(root_resp);
    free(qbuf);
    free(resp);
    return ret;
}

int run_trace_query(const char *qname, const char *server, const char *qtype_s, int port, bool use_tcp, bool force_udp, bool no_hexdump_query, bool no_hexdump_response, const query_opts_t *qo, const char *hex_payload, const display_opts_t *dopt) {
    return run_trace_query_impl(qname, server, qtype_s, port, use_tcp, force_udp, no_hexdump_query, no_hexdump_response, qo, hex_payload, dopt);
}

int run_nssearch(const char *qname, const char *server, int port, bool use_tcp, bool force_udp, bool no_hexdump_query, bool no_hexdump_response, query_opts_t qo, const char *hex_payload, const display_opts_t *dopt) {
    (void)dopt;
    bool eff_use_tcp = (!force_udp && use_tcp);
    const char *eff_server = server;
    query_opts_t ns_qo = qo;
    ns_qo.rd_flag = true;
    uint8_t qbuf[65535];
    uint8_t ns_req_mac[64];
    size_t ns_req_mac_len = 0;
    size_t qlen = build_and_sign_query(qbuf, sizeof(qbuf), qname, 2 /* NS */, &ns_qo, ns_req_mac, &ns_req_mac_len);
    if (!no_hexdump_query) {
        printf("Query (%zd bytes):\n", qlen);
        hexdump(qbuf, qlen);
        printf("\n");
    }
    uint8_t resp[65535];
    struct timespec start_ts, end_ts;
    clock_gettime(CLOCK_MONOTONIC, &start_ts);
    ssize_t n = exchange_with_server(eff_server, port, &ns_qo, qbuf, qlen, resp, sizeof(resp), ns_qo.timeout_sec, eff_use_tcp);
    clock_gettime(CLOCK_MONOTONIC, &end_ts);
    if (n > 0) {
        int dt_ms = timespec_diff_ms(&start_ts, &end_ts);
        trace_record_result(eff_server, n, resp, dt_ms, eff_use_tcp ? "TCP" : "UDP");
        if (!no_hexdump_response) {
            printf("Response (%zd bytes):\n", n);
            hexdump(resp, (size_t)n);
            printf("\n");
        }
    }
    if (n <= 0) {
        printf(";; connection timed out; no servers could be reached\n");
        return 9;
    }
    
    if (n < 12) return 1;

    if (!trace_tsig_verified(ns_qo.want_tsig, &ns_qo.tsig_key, resp, (size_t)n, ns_req_mac, ns_req_mac_len, true)) {
        /* T1-M1: the servers named by a reply that does not verify are not asked */
        printf(";; TSIG verification failed, not using the NS records of %s\n", qname);
        return 1;
    }
    int qdcount = (resp[4] << 8) | resp[5];
    int ancount = (resp[6] << 8) | resp[7];
    int nscount = (resp[8] << 8) | resp[9];
    int arcount = (resp[10] << 8) | resp[11];
    
    size_t offset = 12;
    for (int i = 0; i < qdcount; i++) {
        char *dummy;
        if (expand_wire_name(resp, n, offset, &offset, &g_dag_arena, &dummy) != 0) return 1;
        offset += 4;
    }
    
    char ns_names[32][256];
    int ns_count = 0;
    int an_parsed = 0;
    for (; an_parsed < ancount; an_parsed++) {
        dns_record_t rec; uint16_t type;
        if (parse_resource_record(resp, n, &offset, &g_dag_arena, &rec, &type) != 0) break;
        if (type == 2 && ns_count < 32 && rec.rdata_count > 0) {
            snprintf(ns_names[ns_count++], sizeof(ns_names[0]), "%s", rec.rdata[0]);
        }
    }
    int ns_parsed = 0;
    for (; ns_parsed < nscount; ns_parsed++) {
        dns_record_t rec; uint16_t type;
        if (parse_resource_record(resp, n, &offset, &g_dag_arena, &rec, &type) != 0) break;
        if (type == 2 && ns_count < 32 && rec.rdata_count > 0) {
            snprintf(ns_names[ns_count++], sizeof(ns_names[0]), "%s", rec.rdata[0]);
        }
    }

    if (ns_count == 0) {
        printf(";; no NS records found for %s\n", qname);
        return 1;
    }

    struct { char ns_name[256]; char ip[64]; } all_ns_ips[128];
    int all_ns_count = 0;
    bool ns_has_glue[32] = {false};

    // Scan remaining records up to ADDITIONAL section
    for (int i = an_parsed; i < ancount; i++) {
        dns_record_t rec; uint16_t type;
        if (parse_resource_record(resp, n, &offset, &g_dag_arena, &rec, &type) != 0) break;
    }
    for (int i = ns_parsed; i < nscount; i++) {
        dns_record_t rec; uint16_t type;
        if (parse_resource_record(resp, n, &offset, &g_dag_arena, &rec, &type) != 0) break;
    }

    // Scan ADDITIONAL section for glue A/AAAA records (if +glue is active)
    if (qo.use_glue) {
        for (int i = 0; i < arcount; i++) {
            dns_record_t rec; uint16_t type;
            if (parse_resource_record(resp, n, &offset, &g_dag_arena, &rec, &type) != 0) break;
            bool want = false;
            if (type == 1 && (qo.pref_family == AF_UNSPEC || qo.pref_family == AF_INET)) want = true;
            if (type == 28 && (qo.pref_family == AF_UNSPEC || qo.pref_family == AF_INET6)) want = true;
            if (want && rec.rdata_count > 0) {
                for (int j = 0; j < ns_count; j++) {
                    if (strcasecmp(rec.name, ns_names[j]) == 0) {
                        if (qo.glue_indomain && !trace_name_is_subdomain(ns_names[j], qname)) continue;
                        ns_has_glue[j] = true;
                        bool duplicate = false;
                        for (int d = 0; d < all_ns_count; d++) {
                            if (strcmp(all_ns_ips[d].ip, rec.rdata[0]) == 0) { duplicate = true; break; }
                        }
                        if (!duplicate && all_ns_count < 128) {
                            snprintf(all_ns_ips[all_ns_count].ns_name, sizeof(all_ns_ips[all_ns_count].ns_name), "%s", ns_names[j]);
                            snprintf(all_ns_ips[all_ns_count].ip, sizeof(all_ns_ips[all_ns_count].ip), "%s", rec.rdata[0]);
                            all_ns_count++;
                        }
                    }
                }
            }
        }
    }

    // Resolve out-of-bailiwick NS names without glue using getaddrinfo
    for (int j = 0; j < ns_count; j++) {
        if (ns_has_glue[j]) continue;
        char ips[128][64];
        const int n_ips = system_addresses(ns_names[j], qo.pref_family, ips, 128);
        if (n_ips > 0) {
            for (int i = 0; i < n_ips && all_ns_count < 128; i++) {
                const char *ip_str = ips[i];
                bool duplicate = false;
                for (int d = 0; d < all_ns_count; d++) {
                    if (strcmp(all_ns_ips[d].ip, ip_str) == 0) { duplicate = true; break; }
                }
                if (!duplicate) {
                    snprintf(all_ns_ips[all_ns_count].ns_name, sizeof(all_ns_ips[all_ns_count].ns_name), "%s", ns_names[j]);
                    snprintf(all_ns_ips[all_ns_count].ip, sizeof(all_ns_ips[all_ns_count].ip), "%s", ip_str);
                    all_ns_count++;
                }
            }
        } else {
            fprintf(stderr, "couldn't get address for '%.*s': failure\n", shown_len(ns_names[j]), ns_names[j]);
        }
    }

    if (all_ns_count == 0) {
        char clean_first[256];
        snprintf(clean_first, sizeof(clean_first), "%s", ns_names[0]);
        size_t c_len = strlen(clean_first);
        if (c_len > 0) clean_first[dns_name_len_no_root(clean_first, c_len)] = '\0';
        fprintf(stderr, "dig: couldn't get address for '%s': no more\n", clean_first);
        return 9;
    }

    query_opts_t soa_qo = qo;   /* a --hex packet is what the SOA exchange expects an answer to; the NS query and the addresses above keep the dig defaults */
    if (hex_payload) dag_hex_query_opts(&soa_qo, hex_payload);
    for (int k = 0; k < all_ns_count; k++) {
        size_t slen = 0;
        uint8_t soa_req_mac[64];
        size_t soa_req_mac_len = 0;
        if (hex_payload) {
            slen = parse_hex_string(hex_payload, qbuf, sizeof(qbuf));
            if (slen == 0 || slen > sizeof(qbuf)) {
                fprintf(stderr, "Error: Invalid, empty, or oversized hex payload (max %zu bytes)\n", sizeof(qbuf));
                return 1;
            }
        } else {
            slen = build_and_sign_query(qbuf, sizeof(qbuf), qname, 6 /* SOA */, &qo, soa_req_mac, &soa_req_mac_len);
        }
        if (!no_hexdump_query) {
            printf("Query (%zd bytes):\n", slen);
            hexdump(qbuf, slen);
            printf("\n");
        }
        clock_gettime(CLOCK_MONOTONIC, &start_ts);
        ssize_t sn = do_dns_exchange_auto(all_ns_ips[k].ip, port, &soa_qo, qbuf, slen, resp, sizeof(resp), soa_qo.timeout_sec, eff_use_tcp);
        clock_gettime(CLOCK_MONOTONIC, &end_ts);
        int dt_ms = 0;
        if (sn > 0) {
            dt_ms = timespec_diff_ms(&start_ts, &end_ts);
            trace_record_result(all_ns_ips[k].ip, sn, resp, dt_ms, eff_use_tcp ? "TCP" : "UDP");
            if (!no_hexdump_response) {
                printf("Response (%zd bytes):\n", sn);
                hexdump(resp, (size_t)sn);
                printf("\n");
            }
        }
        if (sn > 12) {
            trace_tsig_verified(qo.want_tsig, &qo.tsig_key, resp, (size_t)sn, soa_req_mac, soa_req_mac_len, true);
            int sancount = (resp[6] << 8) | resp[7];
            size_t soff = 12;
            int sqdcount = (resp[4] << 8) | resp[5];
            for (int i = 0; i < sqdcount; i++) {
                char *d;
                if (expand_wire_name(resp, sn, soff, &soff, &g_dag_arena, &d) != 0) break;
                soff += 4;
            }
            for (int i=0; i<sancount; i++) {
                dns_record_t rec; uint16_t type;
                if (parse_resource_record(resp, sn, &soff, &g_dag_arena, &rec, &type) != 0) break;
                if (type == 6 && rec.rdata_count >= 7) {
                    printf("SOA %s %s %s %s %s %s %s from server %s in %d ms\n",
                           rec.rdata[0], rec.rdata[1], rec.rdata[2], rec.rdata[3], rec.rdata[4], rec.rdata[5], rec.rdata[6],
                           all_ns_ips[k].ip, dt_ms);
                    break;
                }
            }
        } else {
            printf(";; connection timed out; no servers could be reached\n");
        }
    }
    return 0;
}
