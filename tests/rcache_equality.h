#ifndef RCACHE_EQUALITY_H
#define RCACHE_EQUALITY_H
/* rcache_equality.h - an answer of the shared response cache has the octets of the answer that is made without it (included by test_response_cache.c).
 *
 * Every question is asked under many conditions (EDNS, DO, size, options, RD / CD, spelling, transport, view).  For each ordered pair of conditions the cache is emptied (a new version of
 * the zone), filled by the question under the first one and asked under the second one: what decides the octets and is not in the key, or does not keep the answer out of the cache, shows
 * as a difference.  Then the same around the size of the answer: it just fits, or misses by one octet.  Unsigned, NSEC and NSEC3 zones with short and long signatures (made up: the server
 * does not check them), under several configurations.  Every difference is printed as "question: filled under A, asked under B".
 */

void query_engine_set_key_for_test(uint64_t k0, uint64_t k1);

#define EQ_MAX_RR 256
typedef struct { char owner[96]; char type[12]; char rdata[1200]; } eq_rr_t;
typedef struct {
    eq_rr_t rr[EQ_MAX_RR];
    int n;
    char *text;
    size_t len, cap;
} eq_zone_t;

enum { EQ_UNSIGNED, EQ_NSEC, EQ_NSEC3 };
enum { EQ_AAAA_FIRST, EQ_A_FIRST, EQ_MANY_ADDRESSES, EQ_TWO_KEYS };   /* the addresses of ns1 and mail (A_FIRST: in the order in which DO writes them); two signatures for each set (a key change) */

static void eq_line(eq_zone_t *z, const char *owner, const char *type, const char *rdata) {
    const size_t need = strlen(owner) + strlen(type) + strlen(rdata) + 32;
    while (z->len + need > z->cap) {
        z->cap = z->cap ? z->cap * 2 : 65536;
        z->text = realloc(z->text, z->cap);
        assert(z->text);
    }
    z->len += (size_t)snprintf(z->text + z->len, z->cap - z->len, "%s 300 IN %s %s\n", owner, type, rdata);
}
static void eq_add(eq_zone_t *z, const char *owner, const char *type, const char *rdata) {
    assert(z->n < EQ_MAX_RR);
    eq_rr_t *r = &z->rr[z->n++];
    snprintf(r->owner, sizeof(r->owner), "%s%s%s.", owner, owner[0] ? "." : "", "eq.test");
    snprintf(r->type, sizeof(r->type), "%s", type);
    snprintf(r->rdata, sizeof(r->rdata), "%s", rdata);
}
static void eq_rrsig_of(eq_zone_t *z, const char *owner, const char *type, int siglen, int tag) {
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    char rd[1200];
    int labels = 0;
    for (const char *p = owner; *p; p++) labels += *p == '.';
    if (owner[0] == '*') labels--;
    int o = snprintf(rd, sizeof(rd), "%s %d %d 300 20300101000000 20260101000000 %d eq.test. ", type, siglen == 64 ? 13 : 8, labels, tag);
    uint32_t h = 2166136261u + (uint32_t)tag;
    for (const char *p = owner; *p; p++) h = (h ^ (uint8_t)*p) * 16777619u;
    for (const char *p = type; *p; p++) h = (h ^ (uint8_t)*p) * 16777619u;
    const int full = siglen / 3 * 4;                      /* 64 octets: 84 characters and "xx=="; 256: 340 and "xx==" (one octet is left over in both) */
    for (int i = 0; i < full; i++) { h = h * 1103515245u + 12345u; rd[o++] = b64[(h >> 16) & 63]; }
    assert(siglen % 3 == 1);
    snprintf(rd + o, sizeof(rd) - (size_t)o, "QQ==");
    eq_line(z, owner, "RRSIG", rd);
}
static bool eq_two_keys;
static void eq_rrsig(eq_zone_t *z, const char *owner, const char *type, int siglen) {
    eq_rrsig_of(z, owner, type, siglen, 4711);
    if (eq_two_keys) eq_rrsig_of(z, owner, type, siglen, 815);
}
static bool eq_below_cut(const char *owner) { return strcmp(owner, "ns.sub.eq.test.") == 0 || strcmp(owner, "h.sub.eq.test.") == 0 || strcmp(owner, "ns.child.eq.test.") == 0; }
static int eq_cmp_name(const void *a, const void *b) { return compare_canonical_name(*(const char *const *)a, *(const char *const *)b); }
static int eq_cmp_str(const void *a, const void *b) { return strcmp((const char *)a, (const char *)b); }

static void eq_type_list(const eq_zone_t *z, const char *owner, const char *more, char *out, size_t cap) {
    size_t o = 0;
    out[0] = '\0';
    for (int i = 0; i < z->n; i++) {
        if (strcmp(z->rr[i].owner, owner) != 0) continue;
        bool seen = false;
        for (int j = 0; j < i; j++) seen = seen || (strcmp(z->rr[j].owner, owner) == 0 && strcmp(z->rr[j].type, z->rr[i].type) == 0);
        if (!seen) o += (size_t)snprintf(out + o, cap - o, " %s", z->rr[i].type);
    }
    if (o) snprintf(out + o, cap - o, "%s", more);
}

/* the zone text: the RRs in the order they were added, with their signatures and the chain of denial records */
static void eq_build(eq_zone_t *z, int kind, int siglen, int variant) {
    static const char *const base[][3] = {
        { "", "SOA", "ns1.eq.test. host.eq.test. 1 3600 600 86400 300" },
        { "", "NS", "ns1.eq.test." }, { "", "NS", "ns2.eq.test." }, { "", "NS", "ns.other.test." },
        { "", "A", "192.0.2.80" }, { "", "MX", "10 mail.eq.test." }, { "", "MX", "20 mail.other.test." }, { "", "TXT", "\"v=spf1 -all\"" },
        { "ns2", "A", "192.0.2.2" }, { "ns2", "AAAA", "2001:db8::2" },
        { "mail", "A", "192.0.2.25" }, { "mail", "AAAA", "2001:db8::25" },
        { "www", "A", "192.0.2.81" }, { "www", "A", "192.0.2.82" }, { "www", "AAAA", "2001:db8::81" },
        { "alias", "CNAME", "www.eq.test." }, { "two", "CNAME", "alias.eq.test." }, { "top", "CNAME", "eq.test." }, { "out", "CNAME", "a.b.outside.example." },
        { "loop1", "CNAME", "loop2.eq.test." }, { "loop2", "CNAME", "loop1.eq.test." }, { "gone", "CNAME", "nothing.eq.test." }, { "tomany", "CNAME", "many.eq.test." }, { "intosub", "CNAME", "h.sub.eq.test." },
        { "_sip._tcp", "SRV", "0 5 5060 mail.eq.test." }, { "MiXeD", "A", "192.0.2.90" },
        { "*.wild", "A", "192.0.2.91" }, { "*.wild", "MX", "10 mail.eq.test." }, { "*.cwild", "CNAME", "www.eq.test." }, { "*.ccwild", "CNAME", "x.cwild.eq.test." },
        { "dn", "DNAME", "eq.test." }, { "dnout", "DNAME", "outside.example." },
        { "sub", "NS", "ns.sub.eq.test." }, { "sub", "NS", "ns1.eq.test." }, { "ns.sub", "A", "192.0.2.53" }, { "h.sub", "A", "192.0.2.54" }, { "deep.ent", "A", "192.0.2.92" },
        { "child", "NS", "ns.child.eq.test." }, { "child", "DS", "4711 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF" }, { "ns.child", "A", "192.0.2.93" },
        { "wide", "NS", "mail.eq.test." }, { "wide", "NS", "some.eq.test." }, { "intowide", "CNAME", "h.wide.eq.test." },      /* (the addresses of some do not fit in 512 octets: dropped without TC) */
    };
    z->n = 0;
    z->len = 0;
    eq_two_keys = variant == EQ_TWO_KEYS;
    for (size_t i = 0; i < sizeof(base) / sizeof(base[0]); i++) eq_add(z, base[i][0], base[i][1], base[i][2]);
    char rd[1200];
    /* glue is written in the order of the zone without DO, and 32 addresses of a name at most */
    if (variant == EQ_AAAA_FIRST) eq_add(z, "ns1", "AAAA", "2001:db8::1");
    eq_add(z, "ns1", "A", "192.0.2.1");
    if (variant != EQ_AAAA_FIRST) eq_add(z, "ns1", "AAAA", "2001:db8::1");
    for (int i = 0; i < 33 && variant == EQ_MANY_ADDRESSES; i++) { snprintf(rd, sizeof(rd), "2001:db8:1::%x", i + 1); eq_add(z, "mail", "AAAA", rd); }
    for (int i = 0; i < 12; i++) { snprintf(rd, sizeof(rd), "\"%d%0130d\"", i, 0); eq_add(z, "large", "TXT", rd); }  /* about 1700 octets */
    for (int i = 0; i < 24; i++) { snprintf(rd, sizeof(rd), "198.51.100.%d", i + 1); eq_add(z, "some", "A", rd); }      /* about 400 octets */
    for (int i = 0; i < 60; i++) { snprintf(rd, sizeof(rd), "203.0.113.%d", i + 1); eq_add(z, "many", "A", rd); }       /* about 1000 */
    for (int i = 0; i < 6; i++) {                                                                                   /* about 900 */
        int o = snprintf(rd, sizeof(rd), "\"%d", i);
        while (o < 140) rd[o++] = 'x';
        snprintf(rd + o, sizeof(rd) - (size_t)o, "\"");
        eq_add(z, "text", "TXT", rd);
    }
    if (kind != EQ_UNSIGNED) {
        int o = snprintf(rd, sizeof(rd), "257 3 %d ", siglen == 64 ? 13 : 8);
        for (int i = 0; i < 84; i++) rd[o++] = 'K';
        snprintf(rd + o, sizeof(rd) - (size_t)o, "QQ==");
        eq_add(z, "", "DNSKEY", rd);
        if (kind == EQ_NSEC3) eq_add(z, "", "NSEC3PARAM", "1 0 0 -");
    }
    const char *names[EQ_MAX_RR];
    int nn = 0;
    for (int i = 0; i < z->n; i++) {
        eq_line(z, z->rr[i].owner, z->rr[i].type, z->rr[i].rdata);
        bool name_seen = false, set_seen = false;
        for (int j = 0; j < i; j++) {
            if (strcmp(z->rr[j].owner, z->rr[i].owner) != 0) continue;
            name_seen = true;
            set_seen = set_seen || strcmp(z->rr[j].type, z->rr[i].type) == 0;
        }
        if (kind == EQ_UNSIGNED || eq_below_cut(z->rr[i].owner)) continue;
        if (!name_seen) names[nn++] = z->rr[i].owner;
        if (!set_seen && !(strcmp(z->rr[i].type, "NS") == 0 && strcmp(z->rr[i].owner, "eq.test.") != 0)) eq_rrsig(z, z->rr[i].owner, z->rr[i].type, siglen);
    }
    char types[256], line[1400];
    if (kind == EQ_NSEC) {
        qsort(names, (size_t)nn, sizeof(names[0]), eq_cmp_name);
        for (int i = 0; i < nn; i++) {
            eq_type_list(z, names[i], " RRSIG NSEC", types, sizeof(types));
            snprintf(line, sizeof(line), "%s%s", names[(i + 1) % nn], types);
            eq_line(z, names[i], "NSEC", line);
            eq_rrsig(z, names[i], "NSEC", siglen);
        }
    } else if (kind == EQ_NSEC3) {
        static const char *const ent[] = { "wild.eq.test.", "cwild.eq.test.", "ccwild.eq.test.", "ent.eq.test.", "_tcp.eq.test." };
        char h[EQ_MAX_RR][200];                                     /* "HASH owner" */
        int nh = 0;
        for (int i = 0; i < nn + 5; i++) {
            const char *nm = i < nn ? names[i] : ent[i - nn];
            char hash[64];
            assert(compute_nsec3_hash(nm, 1, 0, NULL, 0, hash, sizeof(hash)));
            snprintf(h[nh++], sizeof(h[0]), "%s %s", hash, nm);
        }
        qsort(h, (size_t)nh, sizeof(h[0]), eq_cmp_str);
        for (int i = 0; i < nh; i++) {
            char own[64];
            const char *nm = strchr(h[i], ' ') + 1;
            eq_type_list(z, nm, strcmp(nm, "sub.eq.test.") == 0 ? "" : " RRSIG", types, sizeof(types));
            snprintf(own, sizeof(own), "%.32s.eq.test.", h[i]);
            snprintf(line, sizeof(line), "1 0 0 - %.32s%s", h[(i + 1) % nh], types);
            eq_line(z, own, "NSEC3", line);
            eq_rrsig(z, own, "NSEC3", siglen);
        }
    }
}

/* ---- the conditions of a question ---- */
enum { EQO_NONE, EQO_COOKIE, EQO_BADCOOKIE, EQO_NSID, EQO_ECS, EQO_KEEPALIVE, EQO_EXPIRE, EQO_MQTYPE, EQO_KEXT };
typedef struct {
    const char *name;
    bool edns, dnssec, co;
    uint16_t size;
    uint8_t opt;
    bool rd, cd, upper, tcp, view2;
} eq_cond_t;
static const eq_cond_t eq_conds[] = {
    { .name = "plain" }, { .name = "plain rd", .rd = true }, { .name = "plain cd", .cd = true }, { .name = "plain upper", .upper = true }, { .name = "plain tcp", .tcp = true },
    { .name = "plain view2", .view2 = true }, { .name = "edns 1232", .edns = true, .size = 1232 }, { .name = "edns 512", .edns = true, .size = 512 },
    { .name = "edns 4096 rd", .edns = true, .size = 4096, .rd = true }, { .name = "edns upper", .edns = true, .size = 1232, .upper = true },
    { .name = "edns tcp", .edns = true, .size = 1232, .tcp = true }, { .name = "edns view2", .edns = true, .size = 1232, .view2 = true },
    { .name = "cookie", .edns = true, .size = 1232, .opt = EQO_COOKIE }, { .name = "cookie 512", .edns = true, .size = 512, .opt = EQO_COOKIE },
    { .name = "bad cookie", .edns = true, .size = 1232, .opt = EQO_BADCOOKIE },
    { .name = "nsid", .edns = true, .size = 1232, .opt = EQO_NSID }, { .name = "ecs", .edns = true, .size = 1232, .opt = EQO_ECS },
    { .name = "keepalive tcp", .edns = true, .size = 1232, .opt = EQO_KEEPALIVE, .tcp = true }, { .name = "expire", .edns = true, .size = 1232, .opt = EQO_EXPIRE },
    { .name = "mqtype", .edns = true, .size = 1232, .opt = EQO_MQTYPE }, { .name = "karidns ext", .edns = true, .size = 1232, .opt = EQO_KEXT },
    { .name = "co", .edns = true, .size = 1232, .co = true },
    { .name = "do 1232", .edns = true, .dnssec = true, .size = 1232 }, { .name = "do 512", .edns = true, .dnssec = true, .size = 512 },
    { .name = "do 800", .edns = true, .dnssec = true, .size = 800 }, { .name = "do rd cd", .edns = true, .dnssec = true, .size = 1232, .rd = true, .cd = true },
    { .name = "do upper", .edns = true, .dnssec = true, .size = 1232, .upper = true }, { .name = "do tcp", .edns = true, .dnssec = true, .size = 1232, .tcp = true },
    { .name = "do view2", .edns = true, .dnssec = true, .size = 1232, .view2 = true }, { .name = "do cookie", .edns = true, .dnssec = true, .size = 1232, .opt = EQO_COOKIE },
    { .name = "do nsid", .edns = true, .dnssec = true, .size = 1232, .opt = EQO_NSID }, { .name = "do co", .edns = true, .dnssec = true, .size = 1232, .co = true },
};
#define EQ_NCOND (sizeof(eq_conds) / sizeof(eq_conds[0]))

static size_t eq_request(uint8_t *b, char *qname, size_t qcap, const char *name, uint16_t qtype, const eq_cond_t *c) {
    snprintf(qname, qcap, "%s", name);
    if (c->upper) for (char *p = qname; *p; p += p[1] ? 2 : 1) if (*p >= 'a' && *p <= 'z') *p = (char)(*p - 32);        /* every other letter */
    size_t n = 0;
    build_simple_query(b, &n, 0x4711, qname, qtype);
    b[2] = c->rd ? 1 : 0;
    b[3] = c->cd ? 0x10 : 0;
    if (!c->edns) return n;
    b[11] = 1;
    const uint8_t fix[11] = { 0, 0, 41, (uint8_t)(c->size >> 8), (uint8_t)c->size, 0, 0, (uint8_t)((c->dnssec ? 0x80 : 0) | (c->co ? 0x40 : 0)), 0, 0, 0 };
    static const uint8_t cookie[] = { 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8 }, bad[] = { 0, 10, 0, 3, 1, 2, 3 }, nsid[] = { 0, 3, 0, 0 }, ecs[] = { 0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2 },
                         keep[] = { 0, 11, 0, 0 }, expire[] = { 0, 9, 0, 0 };
    memcpy(b + n, fix, 11);
    size_t rdlen_at = n + 9, o = n + 11;
    const uint8_t *opt = NULL;
    size_t ol = 0;
    switch (c->opt) {
    case EQO_COOKIE: opt = cookie; ol = sizeof(cookie); break;
    case EQO_BADCOOKIE: opt = bad; ol = sizeof(bad); break;
    case EQO_NSID: opt = nsid; ol = sizeof(nsid); break;
    case EQO_ECS: opt = ecs; ol = sizeof(ecs); break;
    case EQO_KEEPALIVE: opt = keep; ol = sizeof(keep); break;
    case EQO_EXPIRE: opt = expire; ol = sizeof(expire); break;
    default: break;
    }
    if (c->opt == EQO_MQTYPE) { build_edns_mqtype_query(b, &o, 0x4711, qname, qtype, qtype == 28 ? 1 : 28); return o; }
    if (c->opt == EQO_KEXT) { build_edns_karidns_ext_query(b, &o, 0x4711, qname, qtype); return o; }
    if (ol) memcpy(b + o, opt, ol);
    b[rdlen_at + 1] = (uint8_t)ol;
    return o + ol;
}

typedef struct { uint8_t b[65535]; int len; bool wild; } eq_ans_t;
typedef struct {
    zone_arena_t arena;
    zone_db_entry_t ent;
    zone_db_entry_t *entries[1];
    char *acl1[1], *acl2[1];
    view_snapshot_t view[2];
    zone_db_snapshot_t snap;
    view_config_t vcfg[2];
    server_config_t cfg;
    uint64_t pairs, cross_hits, diffs, dname_case;
    const char *what;
} eq_world_t;

static void eq_ask(eq_world_t *w, const char *name, uint16_t qtype, const eq_cond_t *c, bool cache, eq_ans_t *a) {
    uint8_t req[600];
    char qname[256];
    static compress_ctx_t cc;
    const size_t n = eq_request(req, qname, sizeof(qname), name, qtype, c);
    zone_db_entry_t *m = NULL;
    w->arena.rcache_ok = cache;
    a->len = process_dns_query_impl(req, n, a->b, c->tcp ? 65535 : 512, qname, qtype, c->view2 ? "198.51.100.7" : "192.0.2.7", &cc, c->tcp, NULL, &w->snap, &w->cfg, &m);
    a->wild = t_query_rrl_info.wildcard;
    if (c->opt != EQO_COOKIE) return;
    for (int i = 0; i + 28 <= a->len; i++)                      /* the server cookie has the time in it (RFC 9018) */
        if (memcmp(a->b + i, "\0\12\0\30\1\2\3\4\5\6\7\10", 12) == 0) memset(a->b + i + 12, 0, 16);
}
static uint64_t eq_hits(eq_world_t *w) { return atomic_load(&zone_x_need(&w->ent)->obs.wirecache_hits); }

/* The zone has a new version: what is in the cache is not found any more.  Its number is of the server's own counter, as at each publication: the cache is not emptied between two worlds, whose zones
 * have the same names and whose configurations the same number, and a number that another world had finds the answers of that world (a count of its own for each world did that). */
static void eq_new_version(eq_world_t *w) { atomic_store(&w->arena.ver.generation, zone_data_generation_next()); }

/* fill the empty cache under a, ask under b: ref is b's answer without the cache */
static void eq_pair(eq_world_t *w, const char *name, uint16_t qtype, const eq_cond_t *a, const eq_cond_t *b, const eq_ans_t *ref) {
    static eq_ans_t t;
    eq_new_version(w);
    eq_ask(w, name, qtype, a, true, &t);
    const uint64_t h0 = eq_hits(w);
    eq_ask(w, name, qtype, b, true, &t);
    w->pairs++;
    if (eq_hits(w) != h0 && a != b) w->cross_hits++;
    if (t.len == ref->len && t.wild == ref->wild && (t.len <= 0 || memcmp(t.b, ref->b, (size_t)t.len) == 0)) return;
    if (t.len == ref->len && t.wild == ref->wild && strstr(name, ".dn") && a->upper != b->upper) {
        /* known: the CNAME that a DNAME makes has the labels of the question in the spelling of whoever filled the cache (the same name, RFC 4343) */
        bool same = true;
        for (int i = 0; i < t.len; i++) same = same && tolower(t.b[i]) == tolower(ref->b[i]);
        if (same) { w->dname_case++; return; }
    }
    if (w->diffs++ < 20) printf("  DIFF %s: %s type %u: filled under '%s' (%u), asked under '%s' (%u): %d octets, %d without the cache\n", w->what, name, qtype, a->name, a->size, b->name, b->size, t.len, ref->len);
}

static void eq_zone_run(eq_world_t *w) {
    static const char *const names[] = { "eq.test.", "www.eq.test.", "ns1.eq.test.", "mail.eq.test.", "alias.eq.test.", "two.eq.test.", "top.eq.test.", "out.eq.test.", "loop1.eq.test.", "gone.eq.test.", "tomany.eq.test.",
        "intosub.eq.test.", "intowide.eq.test.", "_sip._tcp.eq.test.", "mixed.eq.test.", "x.wild.eq.test.", "y.cwild.eq.test.", "z.ccwild.eq.test.", "www.dn.eq.test.", "a.dnout.eq.test.", "dn.eq.test.", "sub.eq.test.", "child.eq.test.",
        "h.sub.eq.test.", "ent.eq.test.", "deep.ent.eq.test.", "none.eq.test.", "some.eq.test.", "many.eq.test.", "text.eq.test.", "large.eq.test." };
    static const uint16_t types[] = { 1, 28, 2, 6, 15, 16, 5, 33, 39, 43, 48, 255, 47, 65 };
    static eq_ans_t ref[EQ_NCOND], at[4];
    for (size_t n = 0; n < sizeof(names) / sizeof(names[0]); n++) {
        for (size_t t = 0; t < sizeof(types) / sizeof(types[0]); t++) {
            for (size_t c = 0; c < EQ_NCOND; c++) eq_ask(w, names[n], types[t], &eq_conds[c], false, &ref[c]);
            for (size_t a = 0; a < EQ_NCOND; a++)
                for (size_t b = 0; b < EQ_NCOND; b++) eq_pair(w, names[n], types[t], &eq_conds[a], &eq_conds[b], &ref[b]);
            /* the sizes around the whole answer */
            for (int d = 0; d < 2; d++) {
                eq_cond_t whole = { .name = "whole", .edns = true, .dnssec = d != 0, .size = 4096 };
                eq_ask(w, names[n], types[t], &whole, false, &at[0]);
                if (at[0].len < 514 || at[0].len > 4000 || w->cfg.udp_bufsize < at[0].len) continue;
                eq_cond_t s[4] = { whole, whole, whole, whole };
                for (int k = 1; k < 4; k++) {
                    s[k].size = (uint16_t)(at[0].len + k - 2);
                    s[k].name = k == 1 ? "one short" : k == 2 ? "just fits" : "one spare";
                    eq_ask(w, names[n], types[t], &s[k], false, &at[k]);
                }
                for (int a = 0; a < 4; a++)
                    for (int b = 0; b < 4; b++) eq_pair(w, names[n], types[t], &s[a], &s[b], &at[b]);
            }
        }
    }
}

typedef struct { const char *what; uint8_t mr, mr2; uint8_t any; additional_from_auth_t aa; uint16_t bufsize; } eq_cfg_t;

static void eq_world_make(eq_world_t *w, eq_zone_t *z, int kind, int siglen, int variant, const eq_cfg_t *cf) {
    memset(w, 0, sizeof(*w));
    eq_build(z, kind, siglen, variant);
    zone_arena_init(&w->arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "eq.test.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(z->text, z->len, &w->arena, &ctx) >= 0);
    assert(test_build_index(&w->arena, true) == 0);
    w->cfg.minimal_responses = cf->mr;
    w->cfg.minimal_any = cf->any;
    w->cfg.minimal_any_ttl = 86400;
    w->cfg.additional_from_auth = cf->aa;
    w->cfg.udp_bufsize = cf->bufsize ? cf->bufsize : 1232;
    w->cfg.send_extended_errors = true;
    w->cfg.ecs_enable = true;
    w->cfg.rfc10029_mqtype_enable = true;
    w->cfg.max_mqtypes = 4;
    w->cfg.tcp_connection_reuse = true;
    w->cfg.nsid_string = (char *)"eq-nsid";
    w->cfg.cookie_secret_count = 1;
    w->vcfg[0].name = (char *)"v1";
    w->vcfg[1].name = (char *)"v2";
    w->vcfg[0].next = &w->vcfg[1];
    w->vcfg[1].minimal_set = true;
    w->vcfg[1].minimal_responses = cf->mr2;
    w->cfg.views = &w->vcfg[0];
    w->cfg.any_view_minimal = true;
    w->ent.domain = "eq.test.";
    w->ent.view_name = "v1";
    w->entries[0] = &w->ent;
    w->acl1[0] = (char *)"192.0.2.0/24";
    w->acl2[0] = (char *)"any";
    for (int v = 0; v < 2; v++) {
        w->view[v].name = v ? (char *)"v2" : (char *)"v1";
        view_set_entries(&w->view[v], w->entries, 1);
        w->view[v].match_clients = v ? w->acl2 : w->acl1;
        w->view[v].match_clients_count = 1;
    }
    w->snap.views = w->view;
    w->snap.view_count = 2;
    zone_glue_track_build(&w->arena.ver, "eq.test.", &w->view[0], cf->aa);
    build_zone_response_cache(&w->arena.ver, &w->cfg, &w->ent);
    assert(w->arena.rcache_ok);
    atomic_store(&w->ent.rcu.active, &w->arena.ver);
}
static void eq_world_free(eq_world_t *w, eq_zone_t *z) {
    for (int v = 0; v < 2; v++) view_clear_dir(&w->view[v]);
    zone_arena_destroy(&w->arena);
    free(w);
    free(z->text);
    free(z);
}

static const eq_cfg_t eq_cfgs[] = {
    { "default", MINIMAL_NO, MINIMAL_NO, MINIMAL_ANY_NO, ADDITIONAL_AUTH_YES, 0 },
    { "minimal yes, view2 no, 4096", MINIMAL_YES, MINIMAL_NO, MINIMAL_ANY_HINFO, ADDITIONAL_AUTH_YES, 4096 },
    { "no-auth-recursive, view2 no-auth, 4096", MINIMAL_NO_AUTH_RECURSIVE, MINIMAL_NO_AUTH, MINIMAL_ANY_RRSET, ADDITIONAL_AUTH_IN_DOMAIN, 4096 },
    { "additional no, 700", MINIMAL_NO, MINIMAL_YES, MINIMAL_ANY_NO, ADDITIONAL_AUTH_NO, 700 },
};
static const struct { const char *what; int kind, siglen, variant; } eq_kinds[] = {
    { "unsigned", EQ_UNSIGNED, 0, EQ_A_FIRST }, { "unsigned, AAAA first", EQ_UNSIGNED, 0, EQ_AAAA_FIRST }, { "unsigned, 34 addresses", EQ_UNSIGNED, 0, EQ_MANY_ADDRESSES },
    { "NSEC, 64", EQ_NSEC, 64, EQ_AAAA_FIRST }, { "NSEC3, 256", EQ_NSEC3, 256, EQ_A_FIRST }, { "NSEC, 64, two keys", EQ_NSEC, 64, EQ_TWO_KEYS },
};
#define EQ_NCFG (sizeof(eq_cfgs) / sizeof(eq_cfgs[0]))
#define EQ_NKIND (sizeof(eq_kinds) / sizeof(eq_kinds[0]))

static void test_rcache_equals_uncached(void) {
    printf("[TEST] Shared response cache: the octets are those of the answer without it, whoever filled it...\n");
    uint64_t pairs = 0, hits = 0, diffs = 0, spelling = 0;
    for (size_t k = 0; k < EQ_NKIND; k++) {
        for (size_t c = 0; c < EQ_NCFG; c++) {
            eq_zone_t *z = calloc(1, sizeof(*z));
            eq_world_t *w = calloc(1, sizeof(*w));
            assert(z && w);
            eq_world_make(w, z, eq_kinds[k].kind, eq_kinds[k].siglen, eq_kinds[k].variant, &eq_cfgs[c]);
            char what[128];
            snprintf(what, sizeof(what), "%s / %s", eq_kinds[k].what, eq_cfgs[c].what);
            w->what = what;
            eq_zone_run(w);
            printf("  %-65s %7llu pairs, %6llu from another condition's entry, %llu differ\n", what, (unsigned long long)w->pairs, (unsigned long long)w->cross_hits, (unsigned long long)w->diffs);
            assert(w->cross_hits > w->pairs / 30);              /* (the comparison is of cached answers; a loop, SERVFAIL, is not cached) */
            pairs += w->pairs;
            hits += w->cross_hits;
            diffs += w->diffs;
            spelling += w->dname_case;
            eq_world_free(w, z);
        }
    }
    printf("  %llu pairs, %llu hits across conditions, %llu differ, %llu differ only in the spelling of a DNAME's CNAME\n", (unsigned long long)pairs, (unsigned long long)hits, (unsigned long long)diffs,
           (unsigned long long)spelling);
    assert(diffs == 0);
    printf("  [PASS] cached and uncached answers have the same octets\n");
}

/* One world after the other on a cache that has room for all of their answers and is not emptied: no question gets the answer of the world before, which had the same names,
 * another additional section and as many versions */
static void test_rcache_worlds_apart(void) {
    static const char *const names[] = { "www.eq.test.", "mixed.eq.test.", "some.eq.test.", "two.eq.test." };
    static const eq_cond_t cd[] = { { .name = "edns 1232", .edns = true, .size = 1232 }, { .name = "do 1232", .edns = true, .dnssec = true, .size = 1232 } };
    enum { VERSIONS = 60 };
    assert(response_cache_init(8u << 20) > 0);
    static uint64_t seen[2 * EQ_NKIND * (VERSIONS + 1)];
    int n = 0, additional = 0;
    for (size_t k = 0; k < 2 * EQ_NKIND; k++) {               /* each kind of zone with additional-from-auth no, then yes */
        eq_zone_t *z = calloc(1, sizeof(*z));
        eq_world_t *w = calloc(1, sizeof(*w));
        assert(z && w);
        eq_world_make(w, z, eq_kinds[k / 2].kind, eq_kinds[k / 2].siglen, eq_kinds[k / 2].variant, &eq_cfgs[k % 2 ? 0 : 3]);
        for (int v = 0; v <= VERSIONS; v++) {
            if (v) eq_new_version(w);                          /* (the first is that of build_zone_response_cache()) */
            seen[n++] = atomic_load(&w->arena.ver.generation);
            for (size_t q = 0; q < sizeof(names) / sizeof(names[0]) * 2; q++) {
                static eq_ans_t a, b;
                eq_ask(w, names[q / 2], 1, &cd[q % 2], false, &a);
                for (int r = 0; r < 2; r++) {
                    eq_ask(w, names[q / 2], 1, &cd[q % 2], true, &b);
                    if (a.len != b.len || memcmp(a.b, b.b, (size_t)a.len) != 0)
                        printf("  DIFF %s, additional-from-auth %s, version %d (%llu): %s '%s': %d octets, %d without the cache\n", eq_kinds[k / 2].what, k % 2 ? "yes" : "no", v,
                               (unsigned long long)seen[n - 1], names[q / 2], cd[q % 2].name, b.len, a.len);
                    assert(a.len == b.len && memcmp(a.b, b.b, (size_t)a.len) == 0);
                }
                additional += k % 2 && a.b[11] > 1;
            }
        }
        eq_world_free(w, z);
    }
    for (int i = 1; i < n; i++) assert(seen[i] > seen[i - 1]);   /* no version has the number of an earlier one */
    assert(additional > 0);
}

static size_t eq_rnd(uint64_t *s, size_t n) { *s ^= *s << 13; *s ^= *s >> 7; *s ^= *s << 17; return (size_t)((*s >> 20) % n); }
/* The same by chance: a cache of a few sets that is never emptied, any question under any condition and size, now and then a new version of the zone */
static void test_rcache_equals_uncached_random(void) {
    static const char *const names[] = { "eq.test.", "www.eq.test.", "ns1.eq.test.", "ns2.eq.test.", "mail.eq.test.", "alias.eq.test.", "two.eq.test.", "top.eq.test.", "out.eq.test.", "loop1.eq.test.",
        "gone.eq.test.", "tomany.eq.test.", "intowide.eq.test.", "_sip._tcp.eq.test.", "mixed.eq.test.", "wild.eq.test.", "cwild.eq.test.", "www.dn.eq.test.", "a.dnout.eq.test.", "dn.eq.test.", "sub.eq.test.", "child.eq.test.", "h.sub.eq.test.",
        "ent.eq.test.", "deep.ent.eq.test.", "none.eq.test.", "some.eq.test.", "many.eq.test.", "text.eq.test.", "large.eq.test." };
    static const uint16_t types[] = { 1, 1, 1, 1, 28, 28, 28, 2, 6, 15, 16, 5, 33, 39, 43, 48, 255, 47, 65, 46 };
    uint64_t seed = 0;
    if (getenv("KARI_SEED")) seed = strtoull(getenv("KARI_SEED"), NULL, 0);
    else arc4random_buf(&seed, sizeof(seed));
    seed |= 1;
    query_engine_set_key_for_test(seed, ~seed);          /* (which entries push each other out: the same in each run with the seed) */
    printf("[TEST] Shared response cache: the same by chance (KARI_SEED=%llu)...\n", (unsigned long long)seed);
    assert(response_cache_init(20 * 2304 + 63) > 0);
    uint64_t asked = 0, hits = 0, diffs = 0;
    for (size_t k = 0; k < EQ_NKIND; k++) {
        for (size_t c = 0; c < EQ_NCFG; c++) {
            eq_zone_t *z = calloc(1, sizeof(*z));
            eq_world_t *w = calloc(1, sizeof(*w));
            assert(z && w);
            eq_world_make(w, z, eq_kinds[k].kind, eq_kinds[k].siglen, eq_kinds[k].variant, &eq_cfgs[c]);
            const uint64_t h0 = eq_hits(w);
            for (int i = 0; i < 40000; i++) {
                static eq_ans_t a, b;
                eq_cond_t cond = eq_conds[eq_rnd(&seed, EQ_NCOND)];
                if (cond.edns && eq_rnd(&seed, 3) == 0) cond.size = (uint16_t)(400 + eq_rnd(&seed, 1700));
                char name[128];
                const char *n = names[eq_rnd(&seed, sizeof(names) / sizeof(names[0]))];
                const unsigned r = (unsigned)eq_rnd(&seed, 400);
                if (r < 50) snprintf(name, sizeof(name), "r%u.%s", r, n);
                else snprintf(name, sizeof(name), "%s", n);
                const uint16_t type = eq_rnd(&seed, 30) == 0 ? (uint16_t)(1000 + eq_rnd(&seed, 40)) : types[eq_rnd(&seed, sizeof(types) / sizeof(types[0]))];
                if (eq_rnd(&seed, 2000) == 0) eq_new_version(w);
                eq_ask(w, name, type, &cond, false, &a);
                eq_ask(w, name, type, &cond, true, &b);
                asked++;
                bool same = a.len == b.len && a.wild == b.wild;
                const bool dname = strstr(name, ".dn") != NULL;      /* (the spelling: eq_pair()) */
                for (int o = 0; same && o < a.len; o++) same = a.b[o] == b.b[o] || (dname && tolower(a.b[o]) == tolower(b.b[o]));
                if (!same && diffs++ < 20) printf("  DIFF %s / %s: %s type %u, '%s' (%u): %d octets, %d without the cache\n", eq_kinds[k].what, eq_cfgs[c].what, name, type, cond.name, cond.size, b.len, a.len);
            }
            hits += eq_hits(w) - h0;
            eq_world_free(w, z);
        }
    }
    assert(response_cache_init(1u << 20) > 0);
    printf("  %llu questions, %llu hits, %llu differ\n", (unsigned long long)asked, (unsigned long long)hits, (unsigned long long)diffs);
    assert(diffs == 0 && hits > asked / 20);
    printf("  [PASS] the same octets\n");
}
#endif
