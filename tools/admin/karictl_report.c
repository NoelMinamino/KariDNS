/*
 * karictl_report.c - the anonymizer, the secret redactor and the output file of karictl support-report (see karictl_report.h).
 */
#include "karictl_report.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define REDACTED "[REDACTED]"
#define REMOVED "[text removed]"
#define TOKEN_MAX 4096u          /* a longer word is no name, address or path: it is not looked at, but left out */
#define SEC_MIN 8u               /* a shorter secret is not looked for in the rest of the report */
#define SEC_BUCKETS 65536u
#define PATH_STOP "\"'()<>,;:="  /* ends a path in a text */

/* The words of karidns.conf that are KariDNS's own (statements, values, categories, record types, algorithms, usual account names): the only
 * words that are written as they are.  A new option belongs here (src/SIBLINGS [config-vocabulary]); tests/run_karictl_support_report_test.sh
 * compares the list with the parser. */
static const char k_vocab[] =
    "__default__ _default _karidns-xfr a aaaa acache-cleaning-interval acache-enable acl acl-ceiling acl-ceiling-match additional-from-auth admin-socket aes afsdb "
    "alert alerts algorithm alias alias-max-refresh-time alias-resolver all all-per-second allow allow-commands allow-from allow-group allow-new-zones "
    "allow-notify allow-program-zones allow-proxy allow-proxy-on allow-query allow-query-cache allow-query-cache-on allow-query-on allow-recursion "
    "allow-recursion-on allow-transfer allow-update allow-update-forwarding allow-v6-synthesis also-notify alt-transfer-source alt-transfer-source-v6 "
    "answer-cookie answer-rrsig-queries any apl attach-cache auth auth-nxdomain auth-query auth-response authpriv auto auto-dnssec auto-reload "
    "automatic-interface-scan avoid-v4-udp-ports avoid-v6-udp-ports axfr backend bind bind-address bindkeys-file blackhole bogus buffered "
    "bulk-rate-limit bulk-threshold ca-file caa cache cache-file cap_enter catalog-zone catalog-zones category cdnskey cds cert cert-file ch channel chaos check-dup-records check-integrity "
    "check-mx check-mx-cname check-names check-sibling check-spf check-srv-cname check-svcb check-wildcard checkds cipher-suites ciphers cleaning-interval client clients-per-query "
    "cname coalesce config configuration conninfo-file console control-channel controls cookie-algorithm cookie-secret copy coresize crit critical cron "
    "csync ctrl-path daemon database database-file database-schema datasize date db-reload-timeout dbstatus deallocate-on-exit debug default default-masters "
    "default-primaries default-ttl default_debug default_stderr default_syslog delegation-only deny deny-answer-addresses deny-answer-aliases dhparam-file dialup "
    "directory disable-algorithms disable-auto-tc-flag disable-ds-digests disable-empty-zone dispatch dlz dname dns64 dns64-contact dns64-server dnskey "
    "dnskey-sig-validity dnsrps-enable dnsrps-library dnsrps-options dnssec dnssec-accept-expired dnssec-dnskey-kskonly dnssec-enable "
    "dnssec-loadkeys-interval dnssec-lookaside dnssec-must-be-secure dnssec-policy dnssec-secure-to-insecure dnssec-update-mode dnssec-validation "
    "dnstap dnstap-identity dnstap-output dnstap-version driver drop ds dscp dual-stack-servers dump-file dynamic dyndb early-drop ecs-enable ecs-tags "
    "ecs-trusted-resolvers edns edns-disabled edns-udp-size edns-version emerg empty-contact empty-server empty-zones-enable ephemeral err error "
    "errors-per-second eui48 eui64 exempt-clients explicit exponential fail fake-iquery false fetch-concurrency fetch-quota-params fetch-rate "
    "fetches-per-server fetches-per-zone file file-format files fixed flush-zones-on-shutdown force forward forward-timeout forwarder forwarders free "
    "frontend fstrm-set- fstrm-set-buffer-hint fstrm-set-flush-timeout fstrm-set-input-queue-size fstrm-set-output-notify-threshold "
    "fstrm-set-output-queue-model fstrm-set-output-queue-size fstrm-set-reopen-interval ftp general geoip-directory glue-cache grant group guarded "
    "has-old-clients heartbeat-interval hesiod hinfo hint hmac-md5 hmac-md5.sig-alg.reg.int hmac-sha1 hmac-sha224 hmac-sha256 hmac-sha384 hmac-sha512 hostname "
    "hostname.bind hot-list-interval hot-list-size hs http http-listener-clients http-port http-streams-per-connection https https-port id.server "
    "identity ignore in in-domain in-memory in-view in-view-settings in-zone include increment inet info ingest-threads inline-signing "
    "interface-interval interval ipcstats ipv4-prefix-length ipv4only-contact ipv4only-enable ipv4only-server ipv6-prefix-length iso8601 iso8601-utc "
    "ixfr ixfr-from-differences ixfr-history ixfr-missing-record journal karictl karidns karidns-db keep-response-order kern key key-directory key-file keys "
    "krb5-self krb5-selfsub krb5-subdomain krb5-subdomain-self-rhs lame-servers lame-ttl listen-on listen-on-v6 lmdb-mapsize loader-group loader-path "
    "loader-state-file loader-threads loader-user loc local local0 local1 local2 local3 local4 local5 local6 local7 localhost localnets location-tags "
    "lock-file log-only log-queries log-responses logging lpr lua mail maintain-ixfr-base managed-keys managed-keys-directory many-answers map master "
    "master-only masterfile-format masterfile-style masters match-clients match-destinations match-mapped-addresses match-recursive-only "
    "max-acache-size max-cache-size max-cache-ttl max-clients-per-query max-ixfr-log-size max-ixfr-ratio max-journal-size max-mqtypes max-ncache-ttl "
    "max-qps max-query-count max-query-restarts max-records max-records-per-type max-recursion-depth max-recursion-queries max-refresh-time max-retry-time max-rsa-exponent-size "
    "max-stale-ttl max-table-size max-transfer-idle-in max-transfer-idle-out max-transfer-time-in max-transfer-time-out max-types-per-name max-udp-size "
    "max-validation-failures-per-fetch max-validations-per-fetch max-zone-bytes max-zone-records max-zone-ttl md5 memory-limit memstatistics "
    "memstatistics-file message-compression min-cache-ttl min-ncache-ttl min-refresh-time min-retry-time min-table-size min-transfer-rate-in "
    "min-update-interval minimal-any minimal-any-ttl minimal-responses minutes mirror mpsc ms ms-self ms-selfsub ms-subdomain ms-subdomain-self-rhs "
    "multi-master mx named named-xfer naptr network new-zones-directory news no no-auth no-auth-recursive no-cache no-case-compress nobody "
    "nocookie-udp-size nodata-per-second none nosit-udp-size not-ready-answer notice notify notify-defer notify-delay notify-rate notify-retr notify-retries "
    "notify-retry-backoff notify-retry-interval notify-source notify-source-v6 notify-tcp-timeout notify-to-soa notrace ns nsec nsec3 nsec3-test-zone "
    "nsec3param nsid nta-lifetime nta-recheck null nxdomain-redirect nxdomains-per-second observatory obspage off on one-answer only openpgpkey "
    "operator opt options owner padding parental-agents parental-source parental-source-v6 park-max park-timeout peers permissions-ceiling pid-file pin plugin plugins poll-interval "
    "port postgresql prefer-server-ciphers preferred-glue prefetch primaries primary primary-only primary-settings print-category print-severity print-time program "
    "program-args program-max-failures program-max-waiting program-reload-line program-timeout program-user program-zone-mode protocols provide-ixfr proxy ptr publish-feed "
    "qname-minimization qps-above qps-scale queries query query-errors query-log-buffer-size query-log-max-qps query-source query-source-v6 querylog "
    "queryport-pool-ports queryport-pool-updateinterval queue-size queue_size random-device rate-limit raw rb read read-only reconfig recursing-file "
    "recursion recursive-clients redirect referrals-per-second reload reload-failures-above reload-zone remote-control remote-hostname remote-servers request-expire request-ixfr "
    "replicate replicated replstatus request-nsid request-sit require-connect require-cookie require-server-cookie reserved-sockets resolver resolver-nonbackoff-tries "
    "resolver-query-timeout resolver-retry-interval resolver-use-dns64 response response-cache-size response-padding response-policy responselog responses "
    "responses-per-second restart-on-crash retransfer reuseport rfc10029-mqtype rfc2308-type1 rollback rollback-window root root-delegation-only "
    "root-key-sentinel router-threads rp rpz rrl-drops-above rrset rrset-order rrsig schema secondaries secondary secondary-stale-max seconds secret secroots-file "
    "security self selfsub selfwild send-cookie send-extended-errors send-report-channel serial-query-rate serial-update-method serve-stale server "
    "server-addresses server-id server-names servfail servfail-ratio-above servfail-ttl session-keyalg session-keyfile session-keyname session-tickets severity sha1 "
    "sig sig-signing-nodes sig-signing-signatures sig-signing-type sig-validity-interval sig0checks-quota sig0checks-quota-exempt sig0key-checks-limit sig0message-checks-limit signer-wait siphash24 "
    "sit-secret size slave slip smimea soa socket socket-path sortlist source source-v6 spf spill spsc sqlite3 srv sshfp sslkeylog stacksize "
    "stale-answer-client-timeout stale-answer-enable stale-answer-ttl stale-cache-enable stale-refresh-time startup-notify-rate state-dir static-stub "
    "statistics-channels statistics-file stats status stderr stop store store-align store-hot-list store-max-zones store-mode store-scrub "
    "store-scrub-interval store-segment-size store-table-memory store-threads storeop stub subdomain suffix support-ixfr suppress-initial-notify svcb "
    "synth-from-dnssec syslog tag tcp tcp-advertised-timeout tcp-clients tcp-connection-reuse tcp-idle-timeout tcp-initial-timeout tcp-keepalive "
    "tcp-keepalive-timeout tcp-listen-queue tcp-mss tcp-only tcp-receive-buffer tcp-reuse-timeout tcp-self tcp-send-buffer tcp-window text timestamp tinydns tkey "
    "tkey-dhkey tkey-domain tkey-gssapi-credential tkey-gssapi-keytab tls tls-clients tls-handshake-share tls-idle-timeout tls-port tls-proxy-path tlsa tlsstats tlsv1.2 tlsv1.3 topology trace transfer-acl-match transfer-failures-above "
    "transfer-fetch-timeout transfer-format transfer-message-size transfer-source transfer-source-v6 transfers transfers-in transfers-out "
    "transfers-per-ns transport treat-cr-as-space true trust-anchor-telemetry trust-anchors trusted-keys try-tcp-refresh tsig tsig-key tx-path tx-user txt type "
    "udp-bufsize udp-receive udp-receive-buffer udp-recvbuf-size udp-send-buffer udp-sndbuf-size unix unixtime unlimited unmatched update "
    "update-acl-match update-check-ksk update-policy update-quota update-security upstreams uri use-alt-transfer-source use-id-pool use-ixfr use-queryport-pool "
    "use-v4-udp-ports use-v6-udp-ports user uucp v6-bias validate-except version version.bind versions view warm-before-serve warn warning wheel window "
    "wire-cache-max-records worker-threads www xfer-in xfer-out yes zero-no-soa-ttl zero-no-soa-ttl-cache zone zone-directory zone-statistics zones "
    "zone-store zone-tcp-mss zone-tcp-sndbuf zone-tcp-window zone-udp-bufsize zoneload zonemd zonestatus zonesub "
    /* and the error codes of the log lines: with their dots they look like names */
#define X(ID, code, levels, calls, prefix, desc) code " "
#include "dns_error_codes.h"
#undef X
    ;

/* directory and file names that say nothing about who runs the server */
static const char k_paths[] =
    "usr local etc var run db log logs lib libexec share bin sbin home root tmp opt srv mnt dev null data state store zones zone master slave primary secondary "
    "keys ssl certs private public conf conf.d karidns karictl named namedb bind dbloader karidns-dbloader karidns-tls tls karidns-ctrl karidns-ctrl-tx ctrl ctrl-admin empty karidns-zone karidns-signer karidns-webadmin control dnstap "
    "queries query responses notify xfer general default security example sample hot hot-list include includes acl acls views rndc plugins plugin ";
/* endings of file names that are kept (a pseudonym takes the part before them) */
static const char k_exts[] =
    "conf zone db log sock socket key pem crt csr sqlite sqlite3 pid signed jnl bak old orig new lua pl sh data cdb json txt crash core sample fstrm tap hot list ";

/* ---- the text buffer ---- */

static void wipe(void *p, size_t n) {
    volatile unsigned char *v = p;
    while (n--) *v++ = 0;
}

void kr_put(kr_buf_t *b, const char *s, size_t n) {
    if (b->oom) return;
    if (b->cap - b->len < n + 1) {
        size_t cap = b->cap ? b->cap : 1024;
        while (cap - b->len < n + 1) cap *= 2;
        char *np = malloc(cap);                      /* (no realloc: it could leave a copy of a secret behind) */
        if (!np) { b->oom = true; return; }
        if (b->len) memcpy(np, b->p, b->len);
        if (b->p) { wipe(b->p, b->len); free(b->p); }
        b->p = np;
        b->cap = cap;
    }
    if (n) memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
}

void kr_puts(kr_buf_t *b, const char *s) { kr_put(b, s, strlen(s)); }

void kr_buf_free(kr_buf_t *b) {
    if (b->p) { wipe(b->p, b->cap); free(b->p); }
    memset(b, 0, sizeof(*b));
}

/* ---- the table of names: a key (its kind, ':', the name in lower case) and the text that stands for it ---- */

typedef struct { char *key, *val; } ent_t;
typedef struct { const char *cat; size_t n; } cat_t;
typedef struct { char *s; size_t n, next; } sec_t;      /* next: the index + 1 of the next one of its bucket */
struct kr_anon {
    bool names, oom;
    ent_t *tab;
    size_t cap, used;                                /* cap: a power of two */
    cat_t cats[24];
    size_t zones, hosts, v4, v6;
    sec_t *sec;                                      /* the secrets seen in the configuration (SEC_MIN characters or more) */
    size_t nsec, sec_cap, *head;                     /* head: SEC_BUCKETS, the index + 1 of the last one */
};

static size_t hash_key(const char *k, size_t cap) {
    uint64_t h = 1469598103934665603ull;
    for (; *k; k++) h = (h ^ (unsigned char)*k) * 1099511628211ull;
    return (size_t)(h ^ (h >> 32)) & (cap - 1);
}

static bool tab_grow(kr_anon_t *a) {
    const size_t nc = a->cap ? a->cap * 2 : 4096;
    ent_t *nt = calloc(nc, sizeof(*nt));
    if (!nt) { a->oom = true; return false; }
    for (size_t i = 0; i < a->cap; i++) {
        if (!a->tab[i].key) continue;
        size_t h = hash_key(a->tab[i].key, nc);
        while (nt[h].key) h = (h + 1) & (nc - 1);
        nt[h] = a->tab[i];
    }
    free(a->tab);
    a->tab = nt;
    a->cap = nc;
    return true;
}

/* "k:name" in lower case; NULL = out of memory */
static char *mk_key(kr_anon_t *a, char kind, const char *s, size_t n) {
    char *k = malloc(n + 3);
    if (!k) { a->oom = true; return NULL; }
    k[0] = kind;
    k[1] = ':';
    for (size_t i = 0; i < n; i++) k[2 + i] = (char)tolower((unsigned char)s[i]);
    k[2 + n] = '\0';
    return k;
}

static const char *tab_get(const kr_anon_t *a, const char *key) {
    for (size_t h = hash_key(key, a->cap); a->tab[h].key; h = (h + 1) & (a->cap - 1))
        if (strcmp(a->tab[h].key, key) == 0) return a->tab[h].val;
    return NULL;
}

/* takes key; returns the stored value (without memory a fixed text, so that no name gets through) */
static const char *tab_put(kr_anon_t *a, char *key, const char *val) {
    char *v = strdup(val);
    if (!v || ((a->used + 1) * 2 > a->cap && !tab_grow(a))) { a->oom = true; free(v); free(key); return "[name]"; }
    size_t h = hash_key(key, a->cap);
    while (a->tab[h].key) h = (h + 1) & (a->cap - 1);
    a->tab[h].key = key;
    a->tab[h].val = v;
    a->used++;
    return v;
}

static const char *look(kr_anon_t *a, char kind, const char *s, size_t n) {
    char *k = mk_key(a, kind, s, n);
    if (!k) return NULL;
    const char *v = tab_get(a, k);
    free(k);
    return v;
}

static void set_words(kr_anon_t *a, char kind, const char *words) {
    for (const char *p = words; *p; ) {
        size_t n = strcspn(p, " ");
        if (n && !look(a, kind, p, n)) {
            char *k = mk_key(a, kind, p, n);
            if (k) tab_put(a, k, "");
        }
        p += n + strspn(p + n, " ");
    }
}

kr_anon_t *kr_anon_new(bool names) {
    kr_anon_t *a = calloc(1, sizeof(*a));
    if (!a) return NULL;
    a->names = names;
    if (!tab_grow(a)) { free(a); return NULL; }
    set_words(a, 'v', k_vocab);
    set_words(a, 'c', k_paths);
    set_words(a, 'x', k_exts);
    return a;
}

void kr_anon_free(kr_anon_t *a) {
    if (!a) return;
    for (size_t i = 0; i < a->cap; i++) { free(a->tab[i].key); free(a->tab[i].val); }
    free(a->tab);
    for (size_t i = 0; i < a->nsec; i++) { wipe(a->sec[i].s, a->sec[i].n); free(a->sec[i].s); }
    free(a->sec);
    free(a->head);
    free(a);
}

bool kr_anon_failed(const kr_anon_t *a) { return a->oom; }

bool kr_vocab_has(kr_anon_t *a, const char *word) { return look(a, 'v', word, strlen(word)) != NULL; }

/* ---- pseudonyms ---- */

/* view-001, key-001, ...: a word that is no domain name, address or path.  One table for all kinds, so that a key named in an ACL is the key
 * that was declared. */
static const char *map_name(kr_anon_t *a, const char *cat, const char *s, size_t n) {
    char *k = mk_key(a, 'n', s, n);
    if (!k) return "[name]";
    const char *v = tab_get(a, k);
    if (v) { free(k); return v; }
    size_t i = 0;
    while (i < sizeof(a->cats) / sizeof(a->cats[0]) - 1 && a->cats[i].cat && strcmp(a->cats[i].cat, cat) != 0) i++;
    a->cats[i].cat = cat;
    char t[64];
    snprintf(t, sizeof(t), "%s-%03zu", cat, ++a->cats[i].n);
    return tab_put(a, k, t);
}

static bool ends_ci(const char *s, size_t n, const char *tail) {
    size_t t = strlen(tail);
    return n >= t && strncasecmp(s + n - t, tail, t) == 0;
}

/* A domain name.  zone-NNN.example for a zone (and for a name in none of the known ones), host-NNN.<zone> for a name inside a known zone; the
 * reverse trees keep their ending. */
static void map_domain(kr_anon_t *a, const char *s, size_t n, bool zone, kr_buf_t *out) {
    bool dot = false;
    if (n == 1 && s[0] == '.') { kr_put(out, s, 1); return; }
    if (n > 1 && s[n - 1] == '.') { dot = true; n--; }
    if (n > 2 && s[0] == '*' && s[1] == '.') { kr_put(out, "*.", 2); s += 2; n -= 2; }
    char *k = mk_key(a, 'd', s, n);
    if (!k) { kr_puts(out, "[name]"); return; }
    const char *v = tab_get(a, k);
    if (v) free(k);
    else {
        char t[128] = "";
        for (size_t i = n > 256 ? n - 256 : 0; !zone && i < n; i++) {      /* (a known name is no longer than that) */
            if (s[i] != '.') continue;
            const char *up = look(a, 'd', s + i + 1, n - i - 1);
            if (up && strncmp(up, "zone-", 5) == 0) { snprintf(t, sizeof(t), "host-%03zu.%s", ++a->hosts, up); break; }
        }
        if (!t[0]) snprintf(t, sizeof(t), "zone-%03zu.%s", ++a->zones,
                            ends_ci(s, n, ".in-addr.arpa") ? "in-addr.arpa" : ends_ci(s, n, ".ip6.arpa") ? "ip6.arpa" : "example");
        v = tab_put(a, k, t);
    }
    kr_puts(out, v);
    if (dot) kr_puts(out, ".");
}

/* an IPv4 address (or a prefix written short, "10/8"): 192.0.2.n, 198.51.100.n, 203.0.113.n (RFC 5737), then <ip-n> */
static void map_v4(kr_anon_t *a, const char *s, size_t n, kr_buf_t *out) {
    char *k = mk_key(a, '4', s, n);
    if (!k) { kr_puts(out, "[address]"); return; }
    const char *v = tab_get(a, k);
    if (v) free(k);
    else {
        static const char *const net[] = { "192.0.2", "198.51.100", "203.0.113" };
        const size_t i = a->v4++;
        char t[48];
        if (i < 3 * 254) snprintf(t, sizeof(t), "%s.%zu", net[i / 254], i % 254 + 1);
        else snprintf(t, sizeof(t), "<ip-%zu>", i + 1);
        v = tab_put(a, k, t);
    }
    kr_puts(out, v);
}

/* an IPv6 address: 2001:db8::n (RFC 3849) */
static void map_v6(kr_anon_t *a, const struct in6_addr *ad, kr_buf_t *out) {
    char s[INET6_ADDRSTRLEN];
    char *k = inet_ntop(AF_INET6, ad, s, sizeof(s)) ? mk_key(a, '6', s, strlen(s)) : NULL;
    if (!k) { kr_puts(out, "[address]"); return; }
    const char *v = tab_get(a, k);
    if (v) free(k);
    else {
        const size_t i = ++a->v6;
        char t[48];
        if (i <= 0xffff) snprintf(t, sizeof(t), "2001:db8::%zx", i);
        else snprintf(t, sizeof(t), "2001:db8::%zx:%zx", i >> 16, i & 0xffff);
        v = tab_put(a, k, t);
    }
    kr_puts(out, v);
}

/* An address at s (at most n characters): writes its pseudonym and returns how many characters it took; 0 = none.  The loopback and the
 * unspecified addresses stay.  A prefix length, port or scope after it is left to the caller. */
static size_t take_ip(kr_anon_t *a, const char *s, size_t n, kr_buf_t *out) {
    char t[64];
    size_t m = 0, colons = 0;
    while (m < n && (isxdigit((unsigned char)s[m]) || s[m] == ':' || s[m] == '.')) { if (s[m] == ':') colons++; m++; }
    if (colons >= 2) {
        for (size_t e = m < sizeof(t) ? m : sizeof(t) - 1; e >= 2; e--) {      /* the longest address at s: 2a00::5.53 and 2a00::5g start with one */
            struct in6_addr ad;
            memcpy(t, s, e);
            t[e] = '\0';
            if (inet_pton(AF_INET6, t, &ad) != 1) continue;
            if (IN6_IS_ADDR_LOOPBACK(&ad) || IN6_IS_ADDR_UNSPECIFIED(&ad)) kr_put(out, s, e);
            else map_v6(a, &ad, out);
            while (e < m && isxdigit((unsigned char)s[e])) e++;                 /* (digits too many: a part of the address all the same) */
            return e;
        }
    }
    for (m = 0; m < n && (isdigit((unsigned char)s[m]) || s[m] == '.'); m++) {}
    while (m > 0 && s[m - 1] == '.') m--;
    if (m < 7 || m > 15) return 0;
    memcpy(t, s, m);
    t[m] = '\0';
    struct in_addr a4;
    if (inet_pton(AF_INET, t, &a4) != 1) return 0;
    if (m < n && (isalnum((unsigned char)s[m]) || s[m] == '_' || s[m] == '-')) return 0;
    if (m + 1 < n && s[m] == '.' && (isalnum((unsigned char)s[m + 1]) || s[m + 1] == '_')) return 0;      /* (1.2.0.192.in-addr.arpa) */
    const uint32_t h = ntohl(a4.s_addr);
    if (h >> 24 == 127 || h == 0 || h == 0xffffffffu) kr_put(out, s, m);
    else map_v4(a, s, m, out);
    return m;
}

/* has a dot inside, and a last label that does not start with a digit (the one of a version number does) */
static bool looks_domain(const char *s, size_t n) {
    if (n && s[n - 1] == '.') n--;
    size_t last = n;
    for (size_t i = 0; i < n; i++) if (s[i] == '.') last = i;
    return last > 0 && last + 1 < n && !isdigit((unsigned char)s[last + 1]);
}

/* one component of a path: known names stay, a zone name inside a file name gets the pseudonym of the zone */
static void map_component(kr_anon_t *a, const char *s, size_t n, kr_buf_t *out) {
    if (n == 0 || (n == 1 && s[0] == '.') || (n == 2 && s[0] == '.' && s[1] == '.') || look(a, 'c', s, n)) { kr_put(out, s, n); return; }
    size_t stem = n;
    if (!look(a, 'd', s, n)) {
        for (size_t e = n; ; ) {                     /* example.com.zone, x.log.0: the endings, from the right */
            size_t d = e;
            while (d > 0 && s[d - 1] != '.') d--;
            if (d < 2) break;
            bool num = e == n && e - d <= 3;
            for (size_t i = d; i < e; i++) num = num && isdigit((unsigned char)s[i]);
            if (!num && !look(a, 'x', s + d, e - d)) break;
            e = d - 1;
            if (!num) stem = e;                      /* (a number only after a known ending: db.10.0.0 is a network) */
        }
    }
    const char *v = look(a, 'd', s, stem);
    if (!v) v = look(a, 'n', s, stem);
    if (look(a, 'c', s, stem)) kr_put(out, s, stem);
    else if (v) kr_puts(out, v);
    else if (looks_domain(s, stem)) map_domain(a, s, stem, false, out);
    else kr_puts(out, map_name(a, "path", s, stem));
    kr_put(out, s + stem, n - stem);
}

static void map_path(kr_anon_t *a, const char *s, size_t n, kr_buf_t *out) {
    for (size_t i = 0; i <= n; ) {
        size_t e = i;
        while (e < n && s[e] != '/') e++;
        map_component(a, s + i, e - i, out);
        if (e < n) kr_put(out, "/", 1);
        i = e + 1;
    }
}

/* all of s[from..n) is digits, and there is at least one */
static bool digits_from(const char *s, size_t from, size_t n) {
    for (size_t i = from; i < n; i++) if (!isdigit((unsigned char)s[i])) return false;
    return from < n;
}

/* 53, 10m, 1d12h, 1.5, 5% */
static bool is_number(const char *s, size_t n) {
    if (n == 0 || n > 20 || !isdigit((unsigned char)s[0])) return false;
    int dots = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '.') { if (++dots > 1 || i + 1 == n) return false; }
        else if (!isdigit((unsigned char)s[i]) && (s[i] == '\0' || !strchr("smhdwkgtbiSMHDWKGTBI%", s[i]))) return false;
    }
    return true;
}

/* what the statement word before a value says about it */
typedef enum { CTX_NONE, CTX_ZONE, CTX_PATH, CTX_NAME } ctx_t;

/* one word of a configuration, or a quoted text: default-deny */
static void map_word(kr_anon_t *a, const char *s, size_t n, ctx_t ctx, const char *cat, kr_buf_t *out) {
    if (n == 0) return;
    if (n == strlen(REDACTED) && memcmp(s, REDACTED, n) == 0) { kr_put(out, s, n); return; }      /* (scrub() was here) */
    if (ctx == CTX_ZONE) { map_domain(a, s, n, true, out); return; }
    if (s[0] == '!' && n > 1) { kr_put(out, "!", 1); map_word(a, s + 1, n - 1, ctx, cat, out); return; }
    if (look(a, 'v', s, n) || (n == 1 && ispunct((unsigned char)s[0]))) { kr_put(out, s, n); return; }
    const size_t t = take_ip(a, s, n, out);
    if (t) {
        if (t < n && s[t] == '/' && n - t <= 4 && digits_from(s, t + 1, n)) kr_put(out, s + t, n - t);
        else if (t < n) kr_puts(out, "[...]");
        return;
    }
    const char *v = look(a, 'n', s, n);
    if (v) { kr_puts(out, v); return; }
    if (look(a, 'd', s, n)) { map_domain(a, s, n, false, out); return; }
    if (is_number(s, n)) { kr_put(out, s, n); return; }
    size_t d = 0;
    while (d < n && (isdigit((unsigned char)s[d]) || s[d] == '.')) d++;
    if (d > 0 && d < n && s[d] == '/' && n - d <= 3 && digits_from(s, d + 1, n)) {      /* 10/8, 172.16/12 */
        map_v4(a, s, d, out);
        kr_put(out, s + d, n - d);
        return;
    }
    const bool blank = memchr(s, ' ', n) || memchr(s, ':', n);
    if (ctx == CTX_PATH || (memchr(s, '/', n) && !blank)) { map_path(a, s, n, out); return; }
    if (blank || memchr(s, '=', n)) { kr_puts(out, REMOVED); return; }
    if (looks_domain(s, n)) {
        size_t e = n;
        while (e > 0 && s[e - 1] != '.') e--;
        if (look(a, 'x', s + e, n - e)) map_component(a, s, n, out);
        else map_domain(a, s, n, false, out);
        return;
    }
    kr_puts(out, map_name(a, cat ? cat : "name", s, n));
}

/* ---- secrets ---- */

/* the bucket of a text of SEC_MIN characters or more: its first 8 */
static size_t sec_hash(const char *s) {
    uint64_t v;
    memcpy(&v, s, sizeof(v));
    return (size_t)((v * 0x9E3779B97F4A7C15ull) >> 48);
}

static void secret_add(kr_anon_t *a, const char *s, size_t n) {
    if (n < SEC_MIN) return;                         /* (a short one would also be a part of ordinary words: it is redacted where it stands) */
    if (!a->head && !(a->head = calloc(SEC_BUCKETS, sizeof(*a->head)))) { a->oom = true; return; }
    const size_t h = sec_hash(s);
    for (size_t k = a->head[h]; k; k = a->sec[k - 1].next) if (a->sec[k - 1].n == n && memcmp(a->sec[k - 1].s, s, n) == 0) return;
    if (a->nsec == a->sec_cap) {
        const size_t nc = a->sec_cap ? a->sec_cap * 2 : 64;
        sec_t *ns = realloc(a->sec, nc * sizeof(*ns));
        if (!ns) { a->oom = true; return; }
        a->sec = ns;
        a->sec_cap = nc;
    }
    char *c = malloc(n);
    if (!c) { a->oom = true; return; }
    memcpy(c, s, n);
    a->sec[a->nsec] = (sec_t){ .s = c, .n = n, .next = a->head[h] };
    a->head[h] = ++a->nsec;
}

static bool has_ci(const char *s, size_t n, const char *w) {
    const size_t l = strlen(w);
    for (size_t i = 0; i + l <= n; i++) if (strncasecmp(s + i, w, l) == 0) return true;
    return false;
}

/* is this the name of something secret (password=, client_secret:, --token)? */
static bool secret_key(const char *s, size_t n) {
    static const char *const in[] = { "password", "passwd", "passphrase", "secret", "apikey", "api_key", "api-key", "credential", "privatekey", "private_key", "private-key" };
    static const char *const end[] = { "token", "pwd", "psk", "hmac", "totp", "authorization", "bearer" };
    if (ends_ci(s, n, "file") || ends_ci(s, n, "path")) return false;
    for (size_t i = 0; i < sizeof(in) / sizeof(in[0]); i++) if (has_ci(s, n, in[i])) return true;
    for (size_t i = 0; i < sizeof(end) / sizeof(end[0]); i++) if (ends_ci(s, n, end[i])) return true;
    return n == 4 && strncasecmp(s, "pass", 4) == 0;
}

/* 32 characters or more of base64 with upper case, lower case and digits, or of hexadecimal: key material wherever it stands */
static bool looks_key(const char *s, size_t n) {
    size_t up = 0, lo = 0, di = 0, sep = 0, hex = 0;
    for (size_t i = 0; i < n; i++) {
        const unsigned char c = (unsigned char)s[i];
        up += isupper(c) != 0; lo += islower(c) != 0; di += isdigit(c) != 0; sep += c == '/' || c == '-' || c == '_'; hex += isxdigit(c) != 0 || c == '=';
    }
    return n >= 32 && (hex == n || (up && lo && di && sep <= n / 8));
}

static bool keych(char c) { return isalnum((unsigned char)c) || c == '_' || c == '-' || c == '.'; }
static bool runch(char c) { return keych(c) || c == '+' || c == '/' || c == '='; }

/* A text with a mark on every character that is a part of a secret.  All rules look at the text itself, none at what another one replaced. */
typedef struct { const char *s; size_t n; unsigned char *m; } mask_t;
static void mark(mask_t *t, size_t from, size_t to) { if (to > from) memset(t->m + from, 1, to - from); }

/* the known secrets, also inside a word */
static void mark_known(const kr_anon_t *a, mask_t *t) {
    size_t done = 0;
    for (size_t i = 0; a->nsec && i + SEC_MIN <= t->n; i++)
        for (size_t k = a->head[sec_hash(t->s + i)]; k; k = a->sec[k - 1].next) {
            const sec_t *c = &a->sec[k - 1];
            if (c->n > t->n - i || i + c->n <= done || memcmp(t->s + i, c->s, c->n) != 0) continue;
            mark(t, i > done ? i : done, i + c->n);
            done = i + c->n;
        }
}

/* the key material in t[b..e): words of letters, digits and the two characters more, with their '=' */
static void mark_keys(mask_t *t, size_t b, size_t e, char x, char y) {
    for (size_t p = b; p < e; ) {
        size_t q = p;
        while (q < e && (isalnum((unsigned char)t->s[q]) || t->s[q] == x || t->s[q] == y)) q++;
        while (q < e && t->s[q] == '=') q++;
        if (looks_key(t->s + p, q - p)) mark(t, p, q);
        p = q > p ? q : p + 1;
    }
}

/* base64 (key-BASE64 and x.BASE64 too), base64url, JSON web tokens */
static void mark_run(mask_t *t, size_t b, size_t e) {
    mark_keys(t, b, e, '+', '/');
    mark_keys(t, b, e, '-', '_');
    for (size_t p = b; p + 10 < e; p++) {
        if (memcmp(t->s + p, "eyJ", 3) != 0 || (p > b && isalnum((unsigned char)t->s[p - 1]))) continue;
        if (memchr(t->s + p, '.', e - p)) mark(t, p, e);
        return;
    }
}

/* the last '@' of s[i..), up to a blank or (line) up to the end of the line; 0 = none.  Kept for the next question about the same text. */
typedef struct { size_t end, at; } at_t;
static size_t last_at(const mask_t *t, size_t i, bool line, at_t *c) {
    if (i >= c->end) {
        c->at = 0;
        for (c->end = i; c->end < t->n && (line ? t->s[c->end] != '\n' : !isspace((unsigned char)t->s[c->end])); c->end++) if (t->s[c->end] == '@') c->at = c->end;
    }
    return c->at > i ? c->at : 0;
}

/* scheme://user:password@host, i behind the "://": the password, or all before the '@' when there is no ':'.  A password may hold any character, also
 * quotes and '/', so the last '@' counts.  Without one: host:port, or a password that is cut off or has a blank in it. */
static void mark_url(mask_t *t, size_t i, at_t *word, at_t *line, size_t *done) {
    if (i < *done) return;
    size_t at = last_at(t, i, false, word), c = i;
    if (at) {
        const char *p = memchr(t->s + i, ':', at - i);
        if (p) c = (size_t)(p - t->s) + 1;
    } else {
        const size_t e = word->end;
        if (c < e && t->s[c] == '[') while (c < e && t->s[c] != ']') c++;
        while (c < e && !strchr(":/?#\"'<>,;()", t->s[c])) c++;
        if (c >= e || t->s[c] != ':') return;
        size_t p = ++c;
        while (p < e && isdigit((unsigned char)t->s[p])) p++;
        if (p - c <= 5 && (p == e || (p > c && strchr("/?#\"'<>,;:.)]", t->s[p])))) return;
        at = last_at(t, e, true, line);
        if (!at) at = e;
    }
    mark(t, c, at);
    *done = at;
}

/* What looks like a secret: password=..., Authorization: ..., scheme://user:pass@host, PEM blocks, key material. */
static void mark_patterns(mask_t *t) {
    const char *s = t->s;
    const size_t n = t->n;
    size_t run = 0, url = 0;                         /* the text up to here has been looked at for key material, for a URL */
    at_t word = { 0, 0 }, line = { 0, 0 };
    for (size_t i = 0; i < n; ) {
        if (n - i >= 11 && memcmp(s + i, "-----BEGIN ", 11) == 0) {
            size_t e = i + 11;
            while (e < n && !(n - e >= 9 && memcmp(s + e, "-----END ", 9) == 0)) e++;
            while (e < n && s[e] != '\n' && s[e] != '"') e++;
            mark(t, i, e);
            i = e;
            continue;
        }
        if (n - i >= 3 && memcmp(s + i, "://", 3) == 0) { i += 3; mark_url(t, i, &word, &line, &url); continue; }
        if (!isalnum((unsigned char)s[i])) { i++; continue; }
        /* the start of a word */
        size_t e = i;
        if (i >= run) {
            for (run = i; run < n && runch(s[run]); run++) {}
            mark_run(t, i, run);
        }
        while (e < n && keych(s[e])) e++;
        size_t v = e;
        bool sec = secret_key(s + i, e - i);
        if (sec) {
            if (v < n && (s[v] == '"' || s[v] == '\'')) v++;           /* "password": VALUE */
            const size_t v0 = v;
            while (v < n && (s[v] == ' ' || s[v] == '\t')) v++;
            /* password=VALUE, --password VALUE, Bearer VALUE; "first pass: ..." is none */
            sec = (v < n && (s[v] == '=' || (s[v] == ':' && e - i > 4))) || (v > v0 && ((i > 0 && s[i - 1] == '-') || ends_ci(s + i, e - i, "bearer")));
        }
        if (!sec) { i = e; continue; }
        while (v < n && (s[v] == ' ' || s[v] == '\t' || s[v] == '=' || s[v] == ':')) v++;
        size_t w = v;
        if (v < n && (s[v] == '"' || s[v] == '\'')) {
            bool lines = false;
            for (w = v + 1; w < n && s[w] != s[v]; ) { lines = lines || s[w] == '\n'; w += (s[w] == '\\' && w + 1 < n) ? 2 : 1; }
            if (w < n && !lines) mark(t, v + 1, w);
            else {                                   /* cut off: the next quote may be the start of another text */
                while (w < n && s[w] != '\n') w++;
                mark(t, v, w);
            }
            w = w < n ? w + 1 : n;
        } else if (ends_ci(s + i, e - i, "authorization")) {      /* Authorization: Bearer VALUE, Digest a=VALUE, b=VALUE: the line, or the quoted text it is in */
            const char q = i > 0 && (s[i - 1] == '"' || s[i - 1] == '\'') ? s[i - 1] : '\n';
            while (w < n && s[w] != '\n' && s[w] != q) w++;
            mark(t, v, w);
        } else {
            while (w < n && !isspace((unsigned char)s[w])) w++;
            mark(t, v, w);
        }
        i = w;
    }
}

/* A text without the secrets in it: the known ones and (patterns) everything that looks like one. */
static void scrub(const kr_anon_t *a, const char *s, size_t n, bool patterns, kr_buf_t *out) {
    if (n == 0) return;
    mask_t t = { s, n, calloc(n, 1) };
    if (!t.m) { out->oom = true; return; }
    mark_known(a, &t);
    if (patterns) mark_patterns(&t);
    for (size_t i = 0, e; i < n; i = e) {
        for (e = i; e < n && t.m[e] == t.m[i]; e++) {}
        if (t.m[i]) kr_puts(out, REDACTED);
        else kr_put(out, s + i, e - i);
    }
    free(t.m);
}

/* ---- the configuration ---- */

static bool word_is(const char *s, size_t n, const char *w) { return strlen(w) == n && strncasecmp(s, w, n) == 0; }

/* secret, cookie-secret, password, ...: every value up to the ';' is redacted.  program-args too: the arguments of a plugin may hold a
 * credential.  A word that a statement word like key or file introduces is a name (key my-secret { ... }), except the plain word secret. */
static bool secret_statement(const char *s, size_t n, ctx_t ctx) {
    while (n > 0 && (s[n - 1] == '=' || s[n - 1] == ':')) n--;
    if (word_is(s, n, "secret")) return true;
    if (ctx != CTX_NONE || !secret_key(s, n)) return ctx == CTX_NONE && word_is(s, n, "program-args");
    for (size_t i = 0; i < n; i++) if (!isalnum((unsigned char)s[i]) && s[i] != '-' && s[i] != '_') return false;
    return true;
}

static ctx_t ctx_of(const char *prev, const char **cat) {
    static const struct { const char *w; ctx_t c; const char *cat; } t[] = {
        { "zone", CTX_ZONE, NULL }, { "view", CTX_NAME, "view" }, { "in-view", CTX_NAME, "view" }, { "key", CTX_NAME, "key" }, { "tsig-key", CTX_NAME, "key" },
        { "acl", CTX_NAME, "acl" }, { "user", CTX_NAME, "user" }, { "group", CTX_NAME, "group" }, { "program-user", CTX_NAME, "user" },
        { "loader-user", CTX_NAME, "user" }, { "loader-group", CTX_NAME, "group" }, { "allow-group", CTX_NAME, "group" }, { "channel", CTX_NAME, "channel" },
        { "server-id", CTX_NAME, "server-id" }, { "dnstap-identity", CTX_NAME, "server-id" }, { "hostname", CTX_NAME, "host" }, { "primaries", CTX_NAME, "primaries" },
        { "masters", CTX_NAME, "primaries" }, { "remote-servers", CTX_NAME, "primaries" }, { "file", CTX_PATH, NULL }, { "directory", CTX_PATH, NULL },
        { "zone-directory", CTX_PATH, NULL }, { "program", CTX_PATH, NULL }, { "include", CTX_PATH, NULL }, { "unix", CTX_PATH, NULL }, { "socket", CTX_PATH, NULL },
    };
    *cat = NULL;
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) if (strcmp(prev, t[i].w) == 0) { *cat = t[i].cat; return t[i].c; }
    const size_t n = strlen(prev);
    return ends_ci(prev, n, "-file") || ends_ci(prev, n, "-path") ? CTX_PATH : CTX_NONE;
}

/* a line end: no blanks before it, at most one empty line (the comments are gone) */
static void put_newline(kr_buf_t *out) {
    while (out->len > 0 && (out->p[out->len - 1] == ' ' || out->p[out->len - 1] == '\t')) out->len--;
    if (out->len == 0 || (out->len >= 2 && out->p[out->len - 1] == '\n' && out->p[out->len - 2] == '\n')) return;
    kr_put(out, "\n", 1);
}

/* true if REDACTED appears anywhere in p[0..n), even after an embedded NUL */
static bool has_redacted(const char *p, size_t n) {
    const size_t r = sizeof(REDACTED) - 1;
    for (size_t i = 0; i + r <= n; i++) if (p[i] == REDACTED[0] && memcmp(p + i, REDACTED, r) == 0) return true;
    return false;
}

/* the text of one word of a configuration, as the report shows it */
static void conf_word(kr_anon_t *a, const char *s, size_t n, ctx_t ctx, const char *cat, kr_buf_t *out) {
    kr_buf_t x = { 0 };
    scrub(a, s, n, true, &x);
    if (x.oom) a->oom = true;
    else if (x.p && a->names) kr_put(out, x.p, x.len);
    else if (x.p && has_redacted(x.p, x.len)) kr_puts(out, REDACTED);
    else if (n > TOKEN_MAX || memchr(s, '\0', n) != NULL) kr_puts(out, REMOVED);
    else map_word(a, s, n, ctx, cat, out);
    kr_buf_free(&x);
}

/* The words are read as the parser of the server reads them (get_raw_token_from_frame() in dns_config_parser.c).  out == NULL: learn only. */
static void conf_walk(kr_anon_t *a, const char *s, size_t n, kr_buf_t *out) {
    char prev[64] = "";
    bool sec = false, args = false;                  /* inside a secret statement; it is program-args */
    int depth = 0;                                   /* of { } inside it */
    kr_buf_t w = { 0 };
    for (size_t i = 0; i < n; ) {
        const char c = s[i];
        if (c == '\n') { if (out) put_newline(out); i++; continue; }
        if (c == ' ' || c == '\t') { if (out) kr_put(out, &c, 1); i++; continue; }
        if (c == '\0' || c == '\r') { i++; continue; }
        if (c == '#' || (c == '/' && i + 1 < n && s[i + 1] == '/')) { while (i < n && s[i] != '\n') i++; continue; }
        if (c == '/' && i + 1 < n && s[i + 1] == '*') {
            i += 2;
            while (i < n && !(s[i] == '*' && i + 1 < n && s[i + 1] == '/')) i++;
            i = i < n ? i + 2 : n;
            if (out && out->len && !isspace((unsigned char)out->p[out->len - 1])) kr_put(out, " ", 1);
            continue;
        }
        if (c == '{' || c == '}' || c == ';') {
            if (sec && c == '{') depth++;
            else if (sec && c == '}' && depth > 0) depth--;
            else if (sec && depth == 0) sec = false;
            prev[0] = '\0';
            if (out) kr_put(out, &c, 1);
            i++;
            continue;
        }
        const bool q = c == '"';
        const size_t b = q ? i + 1 : i;
        size_t e = b;
        if (q) while (e < n && s[e] != '"') e++;
        else while (e < n && s[e] && !strchr(" \t\r\n{};#", s[e]) && !(s[e] == '/' && e + 1 < n && (s[e + 1] == '/' || s[e + 1] == '*'))) e++;
        if (q && e >= n) { if (out) kr_puts(out, "\"" REDACTED "\" [a quoted text that does not end: the rest is left out]\n"); break; }
        i = q ? e + 1 : e;
        const char *t = s + b;
        const size_t l = e - b;
        const char *cat = NULL;
        const ctx_t ctx = ctx_of(prev, &cat);
        w.len = 0;
        if (sec) {
            if (!args) secret_add(a, t, l);
            kr_puts(&w, REDACTED);
        } else {
            if (secret_statement(t, l, ctx)) { sec = true; depth = 0; args = word_is(t, l, "program-args"); }
            if (out || ctx == CTX_ZONE || ctx == CTX_NAME) conf_word(a, t, l, ctx, cat, &w);
        }
        if (out) {
            for (size_t k = 0; k < w.len; k++) if ((unsigned char)w.p[k] < 0x20) w.p[k] = ' ';
            if (q) kr_put(out, "\"", 1);
            if (w.len) kr_put(out, w.p, w.len);
            if (q) kr_put(out, "\"", 1);
        }
        prev[0] = '\0';
        if (ctx == CTX_NONE && l < sizeof(prev)) { for (size_t k = 0; k < l; k++) prev[k] = (char)tolower((unsigned char)t[k]); prev[l] = '\0'; }
    }
    if (w.oom) a->oom = true;
    kr_buf_free(&w);
}

void kr_learn_config(kr_anon_t *a, const char *text, size_t len) { conf_walk(a, text, len, NULL); }

void kr_config(kr_anon_t *a, const char *text, size_t len, kr_buf_t *out) {
    kr_learn_config(a, text, len);                   /* (a name may be used before it is declared) */
    kr_buf_t raw = { 0 };
    conf_walk(a, text, len, &raw);
    if (raw.oom) a->oom = true;
    else if (raw.p) scrub(a, raw.p, raw.len, false, out);      /* (a secret that goes over several words, or that a word and what was left out made) */
    kr_buf_free(&raw);
}

void kr_learn_host(kr_anon_t *a, const char *name) {
    const size_t n = strlen(name), l = strcspn(name, ".");
    if (a->names || l == 0 || look(a, 'v', name, l)) return;
    kr_buf_t d = { 0 };
    if (l < n) map_domain(a, name, n, false, &d);
    kr_buf_free(&d);
    map_name(a, "host", name, l);
}

void kr_path(kr_anon_t *a, const char *path, kr_buf_t *out) { conf_word(a, path, strlen(path), CTX_PATH, NULL, out); }

/* ---- free text ---- */

static bool wordch(char c) { return isalnum((unsigned char)c) || c == '_' || c == '-' || c == '.' || c == '\\' || c == '*' || (unsigned char)c >= 0x80; }

/* what the text up to position i says about the word at i: a kind of name, or nothing (NULL).  *list: the names go on after commas */
static const char *text_ctx(const char *s, size_t i, bool *list, ctx_t *ctx) {
    static const struct { const char *t; ctx_t c; const char *cat; bool list; } before[] = {
        { "zone(s): ", CTX_ZONE, "zone", true }, { "view(s): ", CTX_NAME, "view", true }, { "view ", CTX_NAME, "view", false }, { "server-id ", CTX_NAME, "server-id", false },
        { "running on ", CTX_NAME, "host", false }, { "configuration file: ", CTX_PATH, "path", false }, { "state-file: ", CTX_PATH, "path", false },
        { "://", CTX_NAME, "host", false }, { "@", CTX_NAME, "host", false },
    };
    for (size_t k = 0; k < sizeof(before) / sizeof(before[0]); k++) {
        const size_t l = strlen(before[k].t);
        if (i >= l && memcmp(s + i - l, before[k].t, l) == 0 && (i == l || !isalpha((unsigned char)before[k].t[0]) || !isalpha((unsigned char)s[i - l - 1]))) {
            *list = before[k].list;
            *ctx = before[k].c;
            return before[k].cat;
        }
    }
    return NULL;
}

/* key=value: the kind of name the value is; the last part of the key counts (view of store.recon.pass.view) */
static const char *key_ctx(const char *k, size_t n, ctx_t *ctx) {
    static const struct { const char *k; ctx_t c; const char *cat; } t[] = {
        { "zone", CTX_ZONE, "zone" }, { "zone.name", CTX_ZONE, "zone" }, { "view", CTX_NAME, "view" }, { "name", CTX_NAME, "view" }, { "user", CTX_NAME, "user" },
        { "group", CTX_NAME, "group" }, { "uuid", CTX_NAME, "id" }, { "host", CTX_NAME, "host" }, { "dbname", CTX_NAME, "name" },
    };
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        const size_t l = strlen(t[i].k);
        if (ends_ci(k, n, t[i].k) && (n == l || k[n - l - 1] == '.' || k[n - l - 1] == '_')) { *ctx = t[i].c; return t[i].cat; }
    }
    return NULL;
}

/* labels of the Prometheus text whose values are KariDNS's own words */
static bool own_label(const char *k, size_t n) {
    static const char *const t[] = { "version", "source", "state", "answer", "proto", "rcode", "action", "kind", "reason", "event", "type", "result" };
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) if (word_is(k, n, t[i])) return true;
    return false;
}

static void text_word(kr_anon_t *a, const char *s, size_t n, kr_buf_t *out) {
    size_t e = n, dots = 0;
    while (e > 0 && s[e - 1] == '.') e--;            /* (the end of a sentence) */
    for (size_t i = 0; i < e; i++) dots += s[i] == '.';
    const char *v = digits_from(s, 0, e) ? NULL : look(a, 'n', s, e);
    if (e == 0 || look(a, 'v', s, e) || word_is(s, e, "e.g") || word_is(s, e, "i.e")) kr_put(out, s, e);
    else if (v) kr_puts(out, v);
    else if (look(a, 'd', s, e)) map_domain(a, s, e, false, out);
    else if (looks_domain(s, e)) map_word(a, s, e, CTX_NONE, NULL, out);
    else if (dots >= 3) kr_puts(out, map_name(a, "name", s, e));         /* (192.0.2.1-old: an address in a name) */
    else kr_put(out, s, e);
    kr_put(out, s + e, n - e);
}

/* 10.20.30 is the version of what stands before it: "KariDNS 0.8.0", "OpenSSL: 3.0.16", "server version 17.2.1" */
static bool version_before(const char *s, size_t i) {
    static const char *const t[] = { "version", "release", "karidns", "karictl", "freebsd", "linux", "kernel", "openssl", "libressl", "postgresql", "libpq", "sqlite", "sqlite3", "zfs" };
    while (i > 0 && (s[i - 1] == ' ' || s[i - 1] == '\t' || s[i - 1] == ':' || s[i - 1] == '=' || s[i - 1] == '/')) i--;
    size_t b = i;
    while (b > 0 && i - b < 64 && keych(s[b - 1])) b--;
    for (size_t k = 0; k < sizeof(t) / sizeof(t[0]); k++) if (ends_ci(s + b, i - b, t[k])) return true;
    return (i - b == 1 && tolower((unsigned char)s[b]) == 'v') || (i - b == 3 && strncasecmp(s + b, "ver", 3) == 0);
}

/* The start of an address at s[i] whose end was cut off (the server keeps 119 characters of an error of the loader): 10.20.30, 2a00:1450:40, and
 * whatever stands between a '(' and the end of the line.  Returns its length; 0 = none.  Versions and times are none. */
static size_t cut_ip(const char *s, size_t i, size_t n) {
    size_t e = i, colons = 0, m = i, dots = 0, digits = 0;
    unsigned v = 0;
    bool dec = true;
    for (; e < n && (isxdigit((unsigned char)s[e]) || s[e] == ':' || s[e] == '.'); e++) {
        if (s[e] == ':') { colons++; digits = 0; continue; }
        digits++;
        if (!isdigit((unsigned char)s[e]) && s[e] != '.') dec = false;
        else if (colons < 2 && digits > (colons ? 2 : 3)) dec = false;      /* (no 12:34:56) */
    }
    if (e == i) return 0;
    if (i > 0 && s[i - 1] == '(' && (e == n || s[e] == '\n')) return e - i;
    if (colons >= 2) return (e < n && wordch(s[e])) || (colons == 2 && dec) ? 0 : e - i;
    for (digits = 0; m < n && (isdigit((unsigned char)s[m]) || s[m] == '.'); m++) {
        if (s[m] == '.') { if (digits == 0) break; dots++; digits = 0; v = 0; continue; }
        v = v * 10 + (unsigned)(s[m] - '0');
        if (++digits > 3 || v > 255) return 0;
    }
    if (digits == 0 && m > i) {                      /* 10.20.30. and 10.20.30... */
        if (m < n && wordch(s[m]) && s[m] != '.') return 0;
        m--;
        dots--;
    }
    return dots == 2 && !version_before(s, i) ? m - i : 0;
}

/* The end of a path with blanks in it, e its end up to the first one: "/home/a/Acme Corp/x.conf" goes on while one of the next words has a '/' inside. */
static size_t path_more(const char *s, size_t e, size_t n) {
    size_t p = e;
    for (int k = 0; k < 4 && p + 1 < n && s[p] == ' ' && s[p + 1] != '/'; k++) {
        size_t q = p + 1;
        bool slash = false;
        for (; q < n && !isspace((unsigned char)s[q]) && !strchr(PATH_STOP, s[q]); q++) slash = slash || s[q] == '/';
        if (q == p + 1) break;
        if (slash) { e = q; k = -1; }
        p = q;
    }
    return e;
}

/* The end of the path after "configuration file: " or "state-file: ": the line, or the first " key=" */
static size_t path_line(const char *s, size_t i, size_t n) {
    size_t e = i;
    for (; e < n && s[e] != '\n'; e++) {
        if (s[e] != ' ') continue;
        size_t k = e + 1;
        while (k < n && (isalnum((unsigned char)s[k]) || s[k] == '_')) k++;
        if (k > e + 1 && k < n && s[k] == '=') break;
        if (k > e + 1) e = k - 1;
    }
    while (e > i && s[e - 1] == ' ') e--;
    return e;
}

static void anon_text(kr_anon_t *a, const char *s, size_t n, kr_buf_t *out) {
    const char *cat = NULL;                          /* the kind of name that comes next */
    ctx_t ctx = CTX_NONE;
    bool list = false, own = false;                  /* a list of them; a label value that stays */
    size_t run = 0;                                  /* the end of the text without blanks around i */
    for (size_t i = 0; i < n; ) {
        const char c = s[i], prev = i ? s[i - 1] : ' ';
        size_t e = i;
        if (c == '\n') { list = false; cat = NULL; }
        if (!cat) cat = text_ctx(s, i, &list, &ctx);
        if (i >= run && !isspace((unsigned char)c)) {
            for (run = i; run < n && !isspace((unsigned char)s[run]); run++) {}
            if (run - i > TOKEN_MAX) { kr_puts(out, REMOVED); i = run; own = false; if (!list) cat = NULL; continue; }
        }
        if (c == '"' || (c == '\'' && !isalnum((unsigned char)prev))) {      /* a quoted text on one line (an apostrophe after a letter opens none) */
            for (e = i + 1; e < n && s[e] != c && s[e] != '\n'; e++) {}
            if (e < n && s[e] == c) {
                const char *t = s + i + 1;
                const size_t l = e - i - 1;
                kr_put(out, &c, 1);
                if (own) kr_put(out, t, l);
                else if (l > 0 && t[0] == '/') map_path(a, t, l, out);
                else if (!cat && memchr(t, ' ', l)) anon_text(a, t, l, out);
                else map_word(a, t, l, cat ? ctx : CTX_NONE, cat, out);
                kr_put(out, &c, 1);
                i = e + 1;
                own = false;
                if (!list) cat = NULL;
                continue;
            }
            kr_puts(out, REMOVED);                   /* no end: the text was cut off inside a name */
            i = e;
            own = false;
            continue;
        }
        own = false;
        if (c == '/' && prev == ':' && i + 1 < n && s[i + 1] == '/') { kr_puts(out, "//"); i += 2; cat = NULL; continue; }      /* scheme:// */
        for (e = i; e < n && wordch(s[e]); e++) {}
        if (cat && ctx == CTX_PATH && (c == '/' || (e > i && !word_is(s + i, e - i, "none")))) {
            e = path_line(s, i, n);
            map_path(a, s + i, e - i, out);
            i = e;
            cat = NULL;
            continue;
        }
        if (c == '/' && !wordch(prev)) {             /* an absolute path */
            for (e = i; e < n && !isspace((unsigned char)s[e]) && !strchr(PATH_STOP, s[e]); e++) {}
            e = path_more(s, e, n);
            while (e > i + 1 && s[e - 1] == '.') e--;
            map_path(a, s + i, e - i, out);
            i = e;
            cat = NULL;
            continue;
        }
        if (!wordch(prev)) {
            const size_t t = take_ip(a, s + i, n - i, out);
            const size_t half = t || cat ? 0 : cut_ip(s, i, n);
            if (half) kr_puts(out, "[address]");
            if (t || half) { i += t + half; if (!list) cat = NULL; continue; }
        }
        if (!wordch(c)) { kr_put(out, &c, 1); i++; if (!list) cat = NULL; continue; }
        for (e = i; e < n && wordch(s[e]); e++) {}
        const char *w = s + i;
        const size_t l = e - i;
        if (e < n && s[e] == '=') {                  /* key=value */
            if (look(a, 'd', w, l) || look(a, 'n', w, l)) text_word(a, w, l, out);
            else kr_put(out, w, l);
            kr_put(out, "=", 1);
            i = e + 1;
            list = false;
            cat = key_ctx(w, l, &ctx);
            own = i < n && s[i] == '"' && own_label(w, l);
            continue;
        }
        const bool plain = word_is(w, l, "none") || word_is(w, l, "...") || is_number(w, l) || (l == 1 && !isalnum((unsigned char)w[0]));
        if (cat && !plain) {
            map_word(a, w, l, look(a, 'v', w, l) ? CTX_NONE : ctx, cat, out);
        } else if (word_is(w, l, "zone") && e < n && s[e] == ' ') {      /* "zone lan view x": a zone of one label */
            size_t y = e + 1;
            while (y < n && wordch(s[y])) y++;
            kr_put(out, w, l);
            if (y > e + 1 && n - y >= 6 && memcmp(s + y, " view ", 6) == 0) {
                kr_put(out, " ", 1);
                map_domain(a, s + e + 1, y - e - 1, true, out);
                e = y;
            }
        } else {
            text_word(a, w, l, out);
        }
        i = e;
        if (!list) cat = NULL;
    }
}

void kr_text(kr_anon_t *a, const char *text, size_t len, kr_buf_t *out) {
    kr_buf_t x = { 0 };
    scrub(a, text, len, true, &x);
    if (x.oom) a->oom = true;
    else if (x.p && a->names) kr_put(out, x.p, x.len);
    else if (x.p) anon_text(a, x.p, x.len, out);
    kr_buf_free(&x);
}

/* ---- the file ---- */

static void output_error(const char *path, int e, char *err, size_t errlen) {
    snprintf(err, errlen, "%s: %s", path, e == EEXIST ? "exists already (a file or a symbolic link); nothing was overwritten" : strerror(e));
}

bool kr_check_output(const char *path, char *err, size_t errlen) {
    struct stat st;
    int e = lstat(path, &st) == 0 ? EEXIST : errno;
    if (e == ENOENT) {                               /* as it should be: what about its directory? */
        const char *sl = strrchr(path, '/');
        char *dir = !sl ? strdup(".") : sl == path ? strdup("/") : strndup(path, (size_t)(sl - path));
        e = !dir ? ENOMEM : access(dir, W_OK | X_OK) != 0 ? errno : 0;
        free(dir);
    }
    if (e) output_error(path, e, err, errlen);
    return e == 0;
}

int kr_open_output(const char *path, char *err, size_t errlen) {
    const int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd >= 0 && fchmod(fd, 0600) == 0) return fd;  /* (fchmod: whatever the umask took away) */
    const int e = errno;
    if (fd >= 0) { close(fd); unlink(path); }
    output_error(path, e, err, errlen);
    return -1;
}
