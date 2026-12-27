/*
 * dns_zone_settings.c - the canonical text of the settings of a zone (docs/krs1-spec.md section 5).
 *
 * The text is read with the restricted parser that a secondary uses for the settings of its primary (db_settings_parse()) and written again
 * with one spelling for one meaning.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dns_zone_settings.h"
#include "dns_config_parser.h"

#define ENTRY_MAX (1 + IP_TEXT_SIZE + 4 + 1)      /* '!', address, "/128", NUL */

typedef struct {
    char *buf;
    size_t cap, len;
    bool full;
} text_t;

static void add(text_t *t, const char *s) {
    const size_t n = strlen(s);
    if (t->full || n >= t->cap - t->len) {
        t->full = true;
        return;
    }
    memcpy(t->buf + t->len, s, n + 1);
    t->len += n;
}

/* an address or prefix: the bits behind the prefix zero, the text of RFC 5952, no prefix length for one address */
static void entry_text(const cidr_entry_t *c, bool deny, char out[ENTRY_MAX]) {
    char ip[IP_TEXT_SIZE];
    uint8_t a[16];
    const int bits = c->family == AF_INET ? 32 : 128;
    for (int i = 0; i < 16; i++) a[i] = c->addr[i] & c->mask[i];
    ip_text(c->family, a, ip);
    if (c->is_any) snprintf(out, ENTRY_MAX, "%sany", deny ? "!" : "");
    else if (c->prefix == bits) snprintf(out, ENTRY_MAX, "%s%s", deny ? "!" : "", ip);
    else snprintf(out, ENTRY_MAX, "%s%s/%u", deny ? "!" : "", ip, (unsigned)c->prefix);
}

static bool list_has(char (*v)[ENTRY_MAX], size_t n, const char *s) {
    for (size_t i = 0; i < n; i++)
        if (strcmp(v[i], s) == 0) return true;
    return false;
}

static int str_cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

/* a key name in lower case and without its final dot, in place; false: no domain name of the octets that zone_settings_render() takes */
static bool key_canon(char *k) {
    size_t n = strlen(k);
    if (n > 0 && k[n - 1] == '.') k[--n] = '\0';
    for (size_t i = 0; i < n; i++) {
        if (k[i] >= 'A' && k[i] <= 'Z') k[i] = (char)(k[i] + 32);
        if (k[i] == '.' ? i == 0 || i == n - 1 || k[i - 1] == '.' : !((k[i] >= 'a' && k[i] <= 'z') || (k[i] >= '0' && k[i] <= '9') || k[i] == '_' || k[i] == '-')) return false;
    }
    return n > 0 && n <= 255;
}

/* a list of addresses that lets nobody in: every entry in front of its `none`, or of its end, is a negated one */
static bool lets_nobody(char *const *list, int n) {
    for (int i = 0; i < n; i++) {
        bool deny;
        const bool any = strcmp(acl_rule_split(list[i], &deny), "any") == 0;
        if (!deny) return false;
        if (any) break;
    }
    return n > 0;
}

/* `stmt { entries; key "k"; };`: the entries keep their order (the first match decides), a repeated one is left out, and so is what stands behind an `any` or a
 * `none`; a `none` behind other entries says nothing (no match is a no) and goes too.  A list that lets nobody in is `none` alone.  The keys are sorted.
 * NULL, or what is wrong. */
static const char *add_acl(text_t *t, const char *stmt, char *const *list, int n, char **keys, int nkeys) {
    char (*seen)[ENTRY_MAX] = calloc((size_t)(n > 0 ? n : 1), sizeof(*seen));
    if (!seen) return "out of memory";
    size_t m = 0;
    const char *bad = NULL;
    const bool nobody = lets_nobody(list, n);
    add(t, stmt);
    add(t, nobody ? " { none;" : " {");
    for (int i = 0; i < n; i++) {
        bool deny;
        const char *e = acl_rule_split(list[i], &deny);
        cidr_entry_t c;
        if (!cidr_entry_parse(&c, e)) {
            bad = "an address list has an entry that is no address";      /* (db_settings_parse() refuses it before) */
            break;
        }
        if (c.is_any && deny) break;
        entry_text(&c, deny, seen[m]);
        if (!nobody && !list_has(seen, m, seen[m])) {
            add(t, " ");
            add(t, seen[m++]);
            add(t, ";");
        }
        if (c.is_any) break;
    }
    free(seen);
    for (int i = 0; !bad && i < nkeys; i++)
        if (!key_canon(keys[i])) bad = "allow-transfer has a key name that is no domain name of letters, digits, '-' and '_'";
    if (bad) return bad;
    if (nkeys > 1) qsort(keys, (size_t)nkeys, sizeof(*keys), str_cmp);
    for (int i = 0; i < nkeys; i++) {
        if (i && strcmp(keys[i - 1], keys[i]) == 0) continue;
        add(t, " key \"");
        add(t, keys[i]);
        add(t, "\";");
    }
    add(t, " };\n");
    return NULL;
}

/* the resolvers of the zone data as entries of an address list; one that is no address matches nobody and is left out */
static const char *add_trusted(text_t *t, const acl_entry_t *v, int n) {
    char (*text)[ENTRY_MAX] = calloc((size_t)(n > 0 ? n : 1), sizeof(*text));
    char **list = calloc((size_t)(n > 0 ? n : 1), sizeof(*list));
    const char *bad = "out of memory";
    if (text && list) {
        int m = 0;
        for (int i = 0; i < n; i++) {
            if (!v[i].cidr.valid) continue;
            entry_text(&v[i].cidr, v[i].is_deny, text[m]);
            list[m] = text[m];
            m++;
        }
        static char none[] = "none";
        if (m == 0) list[m++] = none;
        bad = add_acl(t, "ecs-trusted-resolvers", list, m, NULL, 0);
    }
    free(text);
    free(list);
    return bad;
}

size_t zone_settings_canonical(const char *text, size_t len, const acl_entry_t *trusted, int ntrusted, char *out, size_t cap, char *err, size_t errlen) {
    if (cap > 0) out[0] = '\0';
    if (len > KARIDNS_SETTINGS_MAX || cap == 0) {
        snprintf(err, errlen, "the settings are longer than %u octets", KARIDNS_SETTINGS_MAX);
        return (size_t)-1;
    }
    zone_ext_shared_t *sh = db_settings_parse(len ? text : "", len, err, errlen);
    if (!sh) return (size_t)-1;
    zone_ext_t *x = &sh->ext;
    text_t t = { out, cap > KARIDNS_SETTINGS_MAX + 1 ? KARIDNS_SETTINGS_MAX + 1 : cap, 0, false };
    const char *bad = NULL;
    /* no address is let in: then nobody is, on every port and with every kind of match; but where a key is enough the keys decide alone (behind a written `none` they would not count) */
    const bool no_addr = lets_nobody(x->allow_transfer, x->allow_transfer_count), shut = no_addr && (x->tsig_keys_count == 0 || x->transfer_acl_match != ACL_MATCH_ANY);
    char stmt[64];
    if (x->allow_transfer_count > 0 || x->tsig_keys_count > 0)
        bad = add_acl(&t, shut ? "allow-transfer" : xfr_only_text(&x->allow_transfer_only, stmt, sizeof(stmt)), x->allow_transfer, no_addr && !shut ? 0 : x->allow_transfer_count, x->tsig_keys,
                      shut ? 0 : x->tsig_keys_count);
    if (x->transfer_acl_match != ACL_MATCH_DEFAULT && !shut) add(&t, x->transfer_acl_match == ACL_MATCH_ANY ? "transfer-acl-match any;\n" : "transfer-acl-match all;\n");
    if (!bad && ntrusted > 0) bad = add_trusted(&t, trusted, ntrusted);
    else if (!bad && x->ecs_trusted_resolvers_count > 0) bad = add_acl(&t, "ecs-trusted-resolvers", x->ecs_trusted_resolvers, x->ecs_trusted_resolvers_count, NULL, 0);
    /* zone_settings_render() leaves the statement out when the value in force is `yes` and nobody wrote it: both are one content */
    const additional_from_auth_t afa = x->additional_from_auth_specified ? x->additional_from_auth : ADDITIONAL_AUTH_YES;
    add(&t, afa == ADDITIONAL_AUTH_NO ? "additional-from-auth no;\n" : afa == ADDITIONAL_AUTH_IN_DOMAIN ? "additional-from-auth in-domain;\n" : "additional-from-auth yes;\n");
    if (x->zone_udp_bufsize > 0) {
        char num[48];
        snprintf(num, sizeof(num), "zone-udp-bufsize %u;\n", (unsigned)x->zone_udp_bufsize);
        add(&t, num);
    }
    zone_ext_shared_unref(sh);
    if (!bad && t.full) bad = "the settings are too long";
    if (bad) {
        snprintf(err, errlen, "%s", bad);
        out[0] = '\0';
        return (size_t)-1;
    }
    return t.len;
}

bool zone_settings_is_canonical(const char *text, size_t len) {
    char err[200];
    char *out = malloc(KARIDNS_SETTINGS_MAX + 1);
    if (!out) return false;
    const bool ok = zone_settings_canonical(text, len, NULL, 0, out, KARIDNS_SETTINGS_MAX + 1, err, sizeof(err)) == len && memcmp(out, text, len) == 0;
    free(out);
    return ok;
}
