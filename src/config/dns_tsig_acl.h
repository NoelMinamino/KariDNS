#ifndef DNS_TSIG_ACL_H
#define DNS_TSIG_ACL_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "dns_config_parser.h"

bool check_acl(const char *client_ip, char **acl_list, int acl_count);
/* acl_list_parse() is in dns_cidr.h (it needs nothing but the CIDR parser: the database loader builds zone images with it) */
bool check_acl_bin(const char *client_ip, const acl_entry_t *parsed, int count);
tsig_key_t *find_tsig_key_by_name(const server_config_t *cfg, const char *key_name);
/* The key key_name as the view view_name sees it: a key of that view, else a global key (BIND bin/named/tsigconf.c: the ring of a view holds the global
 * keys and the view's own).  view_name NULL or "" (or a view the configuration does not have): the global keys only. */
tsig_key_t *find_tsig_key_in_view(const server_config_t *cfg, const char *view_name, const char *key_name);

/* ---- BIND address match lists (BIND 9.20 ARM, "Address Match Lists" and "acl Block Definition and Usage") ----
 * An aml_t is a list of elements.  Elements are tried in order and the first one that matches decides: a non-negated match allows,
 * a negated match denies, and a list in which nothing matches denies ("If there is no match, access is denied").  An element is
 * an address or prefix, any, none (`!any`, as in BIND: lib/isccfg/aclconf.c; the parser reads it so), localhost, localnets, `key <name>` (the request is signed with a TSIG key of that name,
 * RFC 8945), the name of an acl { } block, or a nested { } list; each can be negated with "!".  A nested list matches only when
 * its own first match is a non-negated one (a negative match inside it counts as "no match", so `!{ !a; any; }; any;` is the usual way
 * to say "only a": the first element denies everyone but a, and a falls through to `any`; the first element alone denies everyone, as
 * "no match" is a denial.  BIND's lib/dns/acl.c does the same).  Lists are immutable once the configuration is published and are
 * shared by reference counting (the settings of a zone, a view and options all point to the lists they were written with). */
enum { AML_E_ANY = 0, AML_E_NET, AML_E_KEY, AML_E_LIST, AML_E_LOCALHOST, AML_E_LOCALNETS, AML_E_NAME };
typedef struct {
    uint8_t kind;
    bool neg;
    char *text;      /* the element as written: NET / NAME (before it is resolved) / KEY (the key name) */
    char *loc;       /* "file:line" of a NAME or KEY element, until the parse has resolved it (NULL afterwards) */
    union {
        cidr_entry_t net;   /* AML_E_NET */
        aml_t *list;        /* AML_E_LIST: a nested list or the list of a named acl (a reference) */
    } u;
} aml_elem_t;

#define AML_MAX_DEPTH 32   /* nesting of lists and acl references that one match may follow */
struct aml {
    _Atomic uint32_t refs;
    int count;
    int cap;
    aml_elem_t *elems;
    uint8_t depth;     /* 1 + the deepest nested list (set when the names are resolved) */
    bool has_addr;     /* some non-key element can match (an address, any, localhost ... or a nested list that has one) */
    bool has_key;      /* some key element, also inside nested lists, wherever it stands: such a list is matched by itself, not by a flat one */
    bool has_live_key; /* ... one that is not behind a `none` or `!any` of its list: what transfer-acl-match all and update-acl-match all ask for */
    bool has_neg_key;  /* a negated key element somewhere (the flat lists of transfer-acl-match cannot say that) */
    bool has_any;      /* an `any` element that is not negated, also inside nested lists */
    bool has_neg_any;  /* an `any` inside a negated nested list somewhere: the flat lists cannot say that (aml_flatten() sets *inexact) */
    bool has_neg_elem; /* some negated element other than `!any`, also inside nested lists (`!any` ends a list: aml_flatten()) */
    bool flat_inexact; /* the flat list of its elements (aml_flatten()) is not the list: a negated key, or a negative match inside a negated list (no match, lib/dns/acl.c); a view is then matched by the list itself */
    bool flat_narrower; /* a negated element of a nested list is followed by another element (config#1): the flat list denies where the list does not, never the other way, so it stays good for allow-transfer and the like; a view is still matched by the list itself */
};

aml_t *aml_new(void);
bool aml_push(aml_t *l, const aml_elem_t *e);      /* e's strings and list are moved into l on success */
aml_t *aml_ref(aml_t *l);
void aml_unref(aml_t *l);                          /* NULL is fine */

/* Who is asked: an address (family AF_INET / AF_INET6, network byte order; addr NULL = unknown, only "any" matches) and the TSIG
 * key the request was verified with (NULL = not signed). */
typedef struct {
    int family;
    const uint8_t *addr;
    const char *key;
} aml_subject_t;
/* ip: text address; buf receives the bytes.  false when ip is not an address. */
bool aml_subject_from_ip(aml_subject_t *s, uint8_t buf[16], const char *ip, const char *key);
/* sa: struct sockaddr_in / sockaddr_in6 (NULL or another family: unknown address) */
void aml_subject_from_sockaddr(aml_subject_t *s, const void *sa, const char *key);

/* > 0: the first element that matched is not negated; < 0: it is negated; 0: nothing matched.  No allocation (query path). */
int aml_match(const aml_t *l, const aml_subject_t *s);
bool aml_allows(const aml_t *l, const aml_subject_t *s);   /* aml_match() > 0 */
/* the address elements alone (key elements never match): what transfer-acl-match / update-acl-match any / all call "the addresses" */
bool aml_allows_addr(const aml_t *l, const aml_subject_t *s);
/* aml_allows() for the client address as text (NULL or not an address: no address) and the TSIG key it was verified with (NULL: not signed) */
bool aml_allows_ip(const aml_t *l, const char *ip, const char *key);
/* Is this a key of the list: does the list name it, with nothing in front of it that refuses it or everybody? */
bool aml_key_named(const aml_t *l, const char *key);
/* ... or one that the list asks s->addr for: it lets the address in with s->key and not without.  { !{ !key k; any; }; 192.0.2.0/24; }, address and key, names k in a negated element only */
bool aml_key_asked(const aml_t *l, const aml_subject_t *s);
/* is there an address that the list lets in for which that is so?  (Not for a query, as aml_admits_unsigned()) */
bool aml_takes_key(const aml_t *l, const char *key_name);
/* ... for any TSIG key of the list? */
bool aml_lists_key(const aml_t *l);
/* does it let some address in without a key?  (Not for a query: it tries the ends of every network of the list) */
bool aml_admits_unsigned(const aml_t *l);

/* localhost and localnets (BIND 9.20 ARM acl block): the addresses of the interfaces of this host, and the networks they are on.
 * One snapshot of getifaddrs(), taken at start-up before the Backend enters capability mode (which does not allow the query);
 * aml_set_interfaces() replaces it (tests; the table is never freed, it is a few hundred bytes). */
typedef struct {
    uint8_t family;      /* AF_INET / AF_INET6 */
    uint8_t addr[16];
    uint8_t mask[16];    /* the netmask of the interface (all ones when the system does not tell) */
} aml_iface_t;
size_t aml_collect_interfaces(aml_iface_t *out, size_t max);   /* getifaddrs(); returns the number written */
void aml_set_interfaces(const aml_iface_t *v, size_t n);
size_t aml_get_interfaces(const aml_iface_t **v);
/* take the snapshot of this host and install it (start-up) */
void aml_init_interfaces(void);

/* the statements of the levels; which = AML_ACL_* */
enum { AML_ACL_QUERY = 0, AML_ACL_QUERY_ON, AML_ACL_TRANSFER, AML_ACL_UPDATE, AML_ACL_NOTIFY };
/* The list that applies to a zone for a statement: the zone's own, else its view's (view_name; NULL or "" = no view), else options'.
 * NULL = written nowhere.  zone may be NULL. */
const aml_t *config_acl_for(const server_config_t *cfg, const zone_config_t *zone, const char *view_name, int which);
/* config_acl_for(AML_ACL_TRANSFER), and the port and transport that this list is for */
const aml_t *config_transfer_acl_for(const server_config_t *cfg, const zone_config_t *zone, const char *view_name, xfr_only_t *only);
/* The list the in-view zone itself writes for the view (in-view-settings view), else NULL: it decides before every other one.
 * only: with AML_ACL_TRANSFER the port and transport it is for (untouched when there is none; NULL: not asked for) */
const aml_t *config_acl_in_view_own(const server_config_t *cfg, const zone_config_t *zone, const char *view_name, int which, xfr_only_t *only);
/* The zone's tsig-key where it has a part in the decision about a transfer through the view, else NULL.  A file zone's always had one, beside the zone's list, the view's or that of options.  It is only the key of the primary
 * for a database zone (PowerDNS: AXFR-MASTER-TSIG) and beside a list that came from the primary.  Beside the in-view zone's own list (config_acl_in_view_own()) the key of a file zone is no way in, but with addresses in that
 * list a request still has to be signed with it or with a key of the list, as in 0.7; the zone's `transfer-acl-match any` takes that away */
char *config_transfer_zone_key(const server_config_t *cfg, const zone_config_t *zone, const char *view_name);
/* transfer-acl-match as it holds for the list that decides in the view (ACL_MATCH_*).  An `any` that came from the primary, or from the settings of a zone of the database, goes with its list, not with one of the in-view zone */
int config_transfer_match(const server_config_t *cfg, const zone_config_t *zone, const char *view_name);
/* Is the query allowed by allow-query and allow-query-on?  key: the TSIG key the request was signed with, local: the address the
 * query came to (sockaddr, or NULL when unknown: allow-query-on then only matches "any").  Always true when none is written. */
bool query_acl_permits(const server_config_t *cfg, const zone_config_t *zone, const char *view_name, const char *client_ip,
                       const char *key, const void *local);
/* the same, with the client's address as the transport has it (client_sa: sockaddr_in / sockaddr_in6, NULL = parse client_ip) */
bool query_acl_permits_sa(const server_config_t *cfg, const zone_config_t *zone, const char *view_name, const char *client_ip,
                          const void *client_sa, const char *key, const void *local);
/* allow-notify applies to the secondary zones; true when the list (zone, view or options) allows the sender */
bool zone_notify_acl_allows(const server_config_t *cfg, const zone_config_t *zone, const char *view_name, const char *client_ip,
                            const char *key_name);

/* Is a transfer (AXFR/IXFR) / a dynamic update from client_ip allowed by the ACLs of the zone?  key_name is the TSIG key the
 * request was verified with, NULL when it was not signed (RFC 8945 §5.2).  transfer: allow-transfer addresses and keys, as
 * transfer-acl-match says (default all: address AND key when both are written; any: address OR key).  update: allow-update,
 * as update-acl-match says (default any: the address matches or the key is named; all: every kind of entry that is written
 * must match).  A zone whose settings come from a database (zone_ext_t.db_acl_ceiling) is also bounded by
 * options { database { acl-ceiling } }: the client must be inside it too, and with no ceiling configured nobody is.  Inside the
 * ceiling = its address matches or the request is signed with a listed key (acl-ceiling-match any, the default); with
 * acl-ceiling-match all and both kinds listed, both (B7b).
 * A transfer list with `port` or `transport` in front of it is for requests that come that way and refuses all others.  With `transport tls` the request also needs a client
 * certificate, or a TSIG with a key that the list or the zone's tsig-key names: RFC 9103 7.5.  Another key of the configuration is not enough.  Which addresses may ask is what the list
 * says, so `{ key k; }` lets every address in that signs with k: that is less than 7.5 asks for (an IP-based ACL and TSIG), as in BIND. */
/* How the request for a transfer came.  Whoever asks has to say it: a list can be for one local port or one transport only */
typedef struct {
    uint8_t transport;     /* XFR_OVER_TCP, _TLS, _UDP */
    uint16_t port;         /* the local port; 0: not known (a list with a port is then not for it) */
    bool client_cert;      /* TLS: the client has shown a certificate that the ca-file of the listener, as it is configured now, accepts */
} xfr_via_t;
/* The port of a local address (sockaddr_in / sockaddr_in6, NULL: 0).  UDP: the address of a query does not always have it; then it is the port of the listeners when all have the same */
uint16_t xfr_local_port(const server_config_t *cfg, const void *sa, bool udp);
bool zone_transfer_acl_allows(const server_config_t *cfg, const zone_config_t *zcfg, const char *client_ip,
                              const char *key_name, const xfr_via_t *via);
/* A client certificate as a connection has shown it.  Whether it counts depends on the configuration in force, so that is asked for each request */
typedef struct {
    bool shown;                    /* karidns-tls has checked one in the handshake, */
    uint32_t set;                  /* with the files of this reload (0: of the start) */
    const listen_addr_t *listener; /* where the connection was accepted */
} xfr_cert_t;
/* Does it count for `transport tls`?  When its listener has a ca-file in cfg, and the check was made with files not older than the reload that named it: karidns-tls keeps the files it has when the new
 * ones cannot be loaded */
bool xfr_cert_counts(const server_config_t *cfg, const xfr_cert_t *cert);
/* Fills in tls_listen_t.ca_since of the new configuration, from the one in force (NULL: none) and the number of the reload */
void tls_ca_since(server_config_t *next, const server_config_t *active, uint32_t reload);
/* The listeners that a statement with this port and transport is for: how many there are, how many of them ask for a client certificate (ca-file), and how many take TLS 1.3 */
typedef struct { int listeners, with_ca, with_tls13; } xfr_only_listeners_t;
xfr_only_listeners_t xfr_only_listeners(const server_config_t *cfg, const xfr_only_t *only);
bool zone_update_acl_allows(const server_config_t *cfg, const zone_config_t *zcfg, const char *client_ip,
                            const char *key_name);
/* The same with the statements of the view and of options taken into account (BIND 9.20 ARM: a zone's allow-transfer / allow-update overrides the
 * view's, which overrides options').  Written in a configuration file with no transfer-acl-match / update-acl-match, the list is evaluated in BIND's
 * way (first match decides, `key` is "signed with that key", ! negates); with the statement written, as the flat lists above say. */
/* 0.8: all that decides who may transfer the zone, as a number (never 0): another one, and somebody may be let in who was not.  The zone's own statements, those of the view and of options, the lists and the
 * secrets of the keys they name, and who comes to the views the zone is seen in.  Only compared, within one process */
uint64_t zone_transfer_rules(const server_config_t *cfg, const zone_config_t *zcfg, const char *domain, const char *owner_view);
bool zone_transfer_acl_allows_in_view(const server_config_t *cfg, const zone_config_t *zcfg, const char *view_name, const char *client_ip,
                                      const char *key_name, const xfr_via_t *via);
bool zone_update_acl_allows_in_view(const server_config_t *cfg, const zone_config_t *zcfg, const char *view_name, const char *client_ip,
                                    const char *key_name);
/* B8: is client_ip inside the address entries of options { database { acl-ceiling } } ("!" excludes, first match decides)?  Used for the
 * ecs-trusted-resolvers list of a database zone: a resolver is trusted only when the zone's list and the ceiling both accept its address
 * (keys of the ceiling do not count: ECS trust has no key).  No ceiling configured: nobody. */
bool db_ceiling_allows_address(const server_config_t *cfg, const char *client_ip);
/* 鍵名 (DNS 名) が同じか。大文字小文字と末尾のドットは区別しない (RFC 4343 §2、D-03) */
bool tsig_key_names_equal(const char *a, const char *b);
/* Is the TSIG key key used anywhere in cfg as a TSIG key: allow-query / -transfer / -update / -notify and match-clients (zone, view, options, acl
 * blocks), a zone tsig-key, primaries / also-notify / remote-servers entries, server { keys }, update-policy, database acl-ceiling?  Writes a
 * description of the first use to where ("zone 'example.test' allow-transfer"). */
bool config_tsig_key_used(const server_config_t *cfg, const char *key, char *where, size_t wsz);

/* 要求の TSIG を調べた結果 (RFC 8945 §5.2)。サーバーは全ての応答をこの結果で仕上げる。 */
typedef enum {
    TSIG_REQ_NONE = 0,  /* TSIG なし */
    TSIG_REQ_VALID,     /* 検証できた。応答は同じ鍵で署名する (§5.3) */
    TSIG_REQ_ERROR,     /* 鍵・MAC・時刻・切り詰めのエラー。NOTAUTH + error (§5.2.1-§5.2.4) */
    TSIG_REQ_FORMERR    /* TSIG が解釈できない。TSIG なしの FORMERR (§5.2、§5.2.2.1) */
} tsig_req_status_t;

typedef struct {
    tsig_req_status_t status;
    bool parse_failed;                 /* TSIG_REQ_FORMERR: the TSIG RR itself does not parse (not the last RR, several, RDATA cut short); BIND 9.20 fails
                                       * dns_message_parse() there and answers FORMERR without OPT.  false: a FORMERR found while verifying (a MAC size outside
                                       * RFC 8945 5.2.2.1), which BIND answers after process_opt(): with OPT (and COOKIE) */
    uint16_t error;                    /* TSIG_REQ_ERROR: 16 BADSIG, 17 BADKEY, 18 BADTIME, 22 BADTRUNC */
    tsig_key_t *key;                   /* VALID、BADTIME、BADTRUNC: 要求を署名した鍵 (設定スナップショット内) */
    size_t stripped_len;               /* TSIG RR を除いた要求の長さ (VALID、ERROR) */
    uint8_t mac[64];                   /* 検証できた要求の MAC (VALID、BADTIME、BADTRUNC) */
    size_t mac_len;
    uint64_t time_signed;              /* 要求の Time Signed と Fudge (BADTIME の応答に使う) */
    uint16_t fudge;
    size_t res_limit;                  /* 応答の上限 (UDP ではクライアントの EDNS サイズ)。エンジンが決める */
    char key_name[DNS_NAME_TEXT_SIZE]; /* 要求の鍵名とアルゴリズム名 (無署名のエラー応答に写す。§5.3.2) */
    char alg_name[DNS_NAME_TEXT_SIZE];
} tsig_request_t;

/* 要求の TSIG を、要求が名乗る鍵名とアルゴリズムで設定の鍵から探して検証する。
 * 切り詰めた MAC は、切り詰めを設定する手段がないので BADTRUNC とする (BIND の既定と同じ。§5.2.4)。
 * view_name: 要求が属する view (先に client のアドレスで決める)。その view だけの key とグローバルの key から探す
 * (NULL か不明な view ならグローバルだけ。BIND の get_matching_view_sync(): view の鍵束で検証する)。
 * client_ip はログ用 (NULL 可)。 */
void tsig_check_request(const server_config_t *cfg, const char *view_name, const uint8_t *req, size_t req_len, const char *client_ip,
                        tsig_request_t *t);
/* tsig_check_request() in two parts: the check alone (what view selection by `match-clients { key ...; }` tries once for each such view, and
 * logs nothing for the views it does not choose), and the log line of a request that failed (TSIG_REQ_ERROR, TSIG_REQ_FORMERR; RFC 8945 §5.2). */
void tsig_check_request_nolog(const server_config_t *cfg, const char *view_name, const uint8_t *req, size_t req_len, tsig_request_t *t);
void tsig_log_request_error(const tsig_request_t *t, const char *client_ip);
/* 応答に付ける TSIG RR の最大バイト数 (VALID と BADTIME/BADTRUNC のときに応答の上限から差し引く)。 */
size_t tsig_response_reserve(const tsig_request_t *t);
/* The octets the TSIG RR will have: the reserve counts the largest MAC, this the one of the algorithm (0.8 A3: the padding of an answer is computed with it) */
size_t tsig_response_wire_size(const tsig_request_t *t);
/* 応答 res[0..res_len) に t に従って TSIG を付ける。NONE と FORMERR はそのまま。
 * 入りきらないときは質問だけにして TC=1、NOERROR で署名する (RFC 8945 §5.3)。
 * 戻り値は新しい長さ。署名できなければ -1。 */
int tsig_finish_response(uint8_t *res, size_t res_len, size_t max_len, const tsig_request_t *t);

#endif /* DNS_TSIG_ACL_H */
