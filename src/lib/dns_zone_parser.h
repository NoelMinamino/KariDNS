#ifndef DNS_ZONE_PARSER_H
#define DNS_ZONE_PARSER_H

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdatomic.h>
#include <sys/types.h>
#include "dns_wire.h"
#include "dns_utils.h"

typedef struct {
    const char *error_message;
    size_t error_offset;
    size_t error_line;     // the line of the record the error is in (1 = the first line of the file named by file_path); 0 = not known
    size_t token_length;
    const char *file_path; // the file the error is in (for an $INCLUDE file); NULL = the file the caller parsed
    char detail[512];      // text of error_message when it has to carry a path ($INCLUDE outside the opened directories)
    int diag_code;         // the karicheck code of the error (dns_diag_code_t, dns_diag.h) when it has one more specific than zone.syntax; 0 = zone.syntax
} parse_error_t;

typedef struct parse_context_s {
    const char *base_dir;
    /* options { directory }: NULL = not set.  A relative $INCLUDE is read from here instead of base_dir (BIND 9.20 ARM 3.5.5.3:
     * relative to named's working directory), and the tree below it is one of the two ranges an $INCLUDE may lie in. */
    const char *directory;
    const char *default_origin;
    bool include_unrestricted; /* a tool that reads every file before it enters its sandbox (karidns-signzone, BIND dnssec-signzone): an $INCLUDE may name any path (absolute, with ".."); the callback decides what it can give */
    bool is_standalone_mode;   /* unused by the $INCLUDE rules: server and karicheck share them (resolve_include_path) */
    parse_error_t *err_out;
    int current_depth;
    char* (*load_file_cb)(struct parse_context_s *ctx, const char *rel_path, dev_t *out_dev, ino_t *out_ino);
    void *user_data;

    // --- for $INCLUDE ---
    char **shared_ttl_io;   // important: write-back place of $TTL. The top-level caller sets the address of its own stack variable;
                            //   every nested (recursive) call must reuse the same pointer.
    char **shared_ecs_tag_io; // write-back place of $ECS-SUBNET (works like shared_ttl_io)
    char **shared_loc_tag_io; // write-back place of $LOCATION (works like shared_ecs_tag_io)
    char **visited_paths;   // stack of ancestors (the current chain of $INCLUDE calls only, not the set of every file visited)
    dev_t *visited_devs;
    ino_t *visited_inos;
    int visited_count;      // スタックの現在の深さ
    int visited_cap;        // visited_paths 配列の容量

    // --- 複数ゾーン・親子ゾーン振り分け用 ---
    const char **all_zone_names;
    int all_zone_count;
    /* tinydns: 省略可。name (正規形) が同じ view のゾーンの頂点かを答える。あれば all_zone_names の
     * 代わりに使い、レコードごとの判定をゾーン数ではなくラベル数に比例させる。 */
    bool (*zone_exists)(const void *ud, const char *name);
    const void *zone_exists_ud;
    /* tinydns: all_zone_names のどのゾーンにも属さないため捨てたレコードの数と、
     * その最初のオーナー名 (arena 内の文字列)。all_zone_names が無ければ数えない。 */
    size_t out_of_zone_count;
    const char *first_out_of_zone;
    /* tinydns: SOA serial に使うデータファイルの mtime (0 = 不明、読み込み時刻を使う)。
     * パーサ自身はファイルを stat しない (X-13: サンドボックス内の再読み込みではパスを使えない)。 */
    time_t source_mtime;
    /* BIND rejects a zone in which a record has no TTL and there is no $TTL, no earlier TTL and no SOA to take one from
     * ("no TTL specified", dns_master_load).  This parser uses 3600 instead; the records that got it are counted here
     * (arena-owned owner name of the first one) so that the caller can warn.  Not counted for tinydns data. */
    size_t no_ttl_count;
    const char *first_no_ttl_owner;
    /* where the first of them is: the file (NULL = the file the caller parsed; otherwise the path of an $INCLUDE file, arena-owned) and
     * the line the record starts on, so that the warning can say file:line */
    const char *first_no_ttl_file;
    size_t first_no_ttl_line;
    /* A character-string of more than 255 octets in a TXT-like record (TXT, SPF, AVC, NINFO, RESINFO, WALLET).  This parser cuts it into
     * 255-octet strings (RFC 1035 section 3.3.14 allows several <character-string>s); BIND 9.20 rejects the zone (its txt_fromtext() refuses
     * a <character-string> longer than 255 octets).  Counted here so that karicheck can warn; the server does not log it. */
    size_t long_txt_count;
    const char *first_long_txt_owner;
    const char *first_long_txt_file;
    size_t first_long_txt_line;
    /* parser-internal: the file being parsed (NULL = the root one) and the line the current record starts on; in_generate keeps the line of
     * a $GENERATE statement for the records it generates */
    const char *cur_file;
    size_t cur_line;
    bool in_generate;
    /* max-records of the zone (0 = no limit): a $GENERATE that would take the zone past it is an error while parsing (zone_arena_check_limits()
     * checks the built zone later).  parser-internal: generated_count, the records the $GENERATE statements of the zone asked for so far
     * ($INCLUDE files too), at most ZONE_GENERATE_TOTAL_MAX. */
    size_t max_records;
    size_t generated_count;
    /* PowerDNS data (dns_pdns_reader.c): BIND's check-svcb rules (dns_svcb_bind_check(): an SVCB in AliasMode with SvcParams, a _dns SVCB without
     * alpn or dohpath) are not applied, as PowerDNS loads and serves those records; a zone file is held to them as named-checkzone holds it
     * unless the configuration says `check-svcb no;` for the zone (BIND 9.20 zoneconf.c: DNS_ZONEOPT_CHECKSVCB, default yes) */
    bool no_check_svcb;
    /* PowerDNS data: the SvcParamKeys ohttp and tls-supported-groups, which PowerDNS 5.1 writes by name, are read (as key8 and key9).  A zone file
     * names them key8 / key9, as BIND 9.20 needs (it does not know the names: syntax error; dns_svcparam_pdns_name()) */
    bool pdns_svc_names;
    /* the zone is read as dnssec-signzone / dnssec-verify read it (dns_master_loadfile() without DNS_MASTER_CHECKNAMES): the owner of an NSEC3 is
     * not held to base32hex (checkowner_nsec3(); named and named-checkzone hold a zone to it: the default) */
    bool no_nsec3_owner_check;
} parse_context_t;

typedef struct {
    char code[2];
    uint8_t prefix[4];
    uint8_t prefix_bits; /* 0..32: CIDR prefix length in bits (prefix[] holds the masked network) */
} tinydns_location_entry_t;

/* S2 / S5 B-2: the sibling zones whose addresses a zone's Additional sections may use (additional-from-auth yes).
 * One malloc block (ids, targets and the target strings follow the struct). The zone data itself is read from the image;
 * this is the only mutable state kept next to it: zone_glue_refresh_dependents() (control thread, writer_lock) rewrites
 * ids[] and built_at after the zone was published. */
typedef struct zone_glue_s {
  uint64_t built_at;     /* the global publish counter when the siblings were looked up */
  int count;
  uint64_t *ids;         /* per target: id of the zone it resolved to in the view (0 = none / the zone itself) */
  const char **targets;  /* per target: name of an NS / MX / SRV target (first MAX_PRELINK_TARGETS distinct, in file order) */
  size_t bytes;          /* the size of the block (zone_version_t.bytes counts it) */
  bool cut;              /* the list is full (MAX_PRELINK_TARGETS): the zone may have targets that are not in it */
} zone_glue_t;

/* RFC 5155 §3.1.7: one NSEC3 RR of a chain, keyed by the hashed owner name (the owner's first label, base32hex;
 * RFC 5155 §2 "hash order" = canonical order of the base32hex labels, compared case-insensitively). */
typedef struct {
  const char *hash;  /* first label of rec->name, not NUL-terminated */
  uint8_t hash_len;
  uint8_t algorithm;   /* chain parameters of rec (RDATA fields 0, 2, 3) */
  uint16_t iterations;
  const char *salt;
  dns_record_t *rec;
} nsec3_index_entry_t;

/* RFC 5155 §4 / §7.2: the NSEC3 RRs with the same hash algorithm, iterations and salt, sorted in hash order. */
typedef struct {
  uint8_t algorithm;
  uint16_t iterations;
  const char *salt;  /* RDATA text: hex digits, "" or "-" (no salt) */
  nsec3_index_entry_t *entries;
  size_t count;
} nsec3_chain_t;

/* R-31: the NSEC3 parameters the zone's denial proofs use, chosen once by build_zone_index() (RFC 5155 §4.1.2:
 * Flags 0 only; §7.3: one of several NSEC3PARAM RRs; §3.1.5: salt of 0-255 octets). param == NULL: no usable
 * NSEC3PARAM at the apex, i.e. the zone does not use NSEC3 for answers. */
typedef struct {
  const dns_record_t *param;  /* the chosen NSEC3PARAM RR (its owner is the apex) */
  const nsec3_chain_t *chain; /* its chain in the NSEC3 index, NULL if the zone has no NSEC3 RR for it */
  uint8_t algorithm;
  uint16_t iterations;
  uint8_t salt_len;
  uint8_t salt[255];
} nsec3_params_t;

/* S5 B-3: what a published version of a zone is. The fields every reader needs: the image, the glue-tracking side block,
 * the response-cache flag and the generation. A published version is a zone_version_t of its own (one small malloc,
 * zone_version_new()); zone_arena_t, the builder, starts with the same fields (as `ver`), so a hand-made arena can stand
 * in for a published version in tests: heap == false means "not owned by the zone entry" and is never freed with it. */
#define ZONE_VERSION_FIELDS                                                              \
  struct zone_image_s *image; /* the compact image (dns_zone_image.h); zone_version_free() frees it */ \
  zone_glue_t *glue;          /* NULL = no sibling addresses are used */                \
  bool rcache_ok;             /* the zone's answers may go into the shared response cache */ \
  bool rcache_do;             /* ... and an answer to a query with the DO bit can have other octets than one without (else both share the entries) */ \
  bool heap;                  /* allocated by zone_version_new(): the zone entry frees it */ \
  _Atomic bool counted;       /* zone_publish() put `bytes` in the zone memory totals (zone_bytes_get()); the cache manager reads it without the writer lock */ \
  size_t bytes;               /* D1a (8.1): what the version holds: the version, its image and the glue block; set when the image is frozen (zone_version_new()) and by zone_glue_track_build() */ \
  /* the published version / any change of a sibling zone: a new value (response cache key). 0 = unpublished/test */ \
  _Atomic uint64_t generation;                                                                       \
  /* R11: the outbound transfers (AXFR / IXFR) that send this version.  A transfer takes it inside a read section and gives  \
   * it back when the stream is over; the retire stack does not free a version while it is above 0 (zone_retire_process()) */ \
  _Atomic int xfr_refs;                                                                                \
  /* 0.8: settings of the zone have come into force while this version was served, maybe those that belong to the next one: the rules for its transfers until then (zone_transfer_rules(), as rules_mark() \
   * makes them short: there is one of these for each zone in memory); 0: none have.  Set once, under the writer lock or by the one thread that installs the zone (zone_rules_note()) */ \
  _Atomic uint32_t rules_before;                                                                       \
  /* 0.7 (store S2): an image that is not a malloc block of this version (it points into a mapped store segment, or is the copy the store \
   * read): image_free(image_ref) gives it back instead of free(image) (zone_version_new_ext()).  NULL: the image is a malloc block */ \
  void (*image_free)(void *ref);                                                                       \
  void *image_ref;
typedef struct zone_version_s {
  ZONE_VERSION_FIELDS
} zone_version_t;

typedef struct zone_arena_s {
  union {
    zone_version_t ver;
    struct { ZONE_VERSION_FIELDS };
  };
  dns_record_t *records;
  size_t count;
  size_t records_cap;
  char **data_pools;      /* data_pool_cap 個 (必要に応じて倍に伸ばす、最大 ZONE_ARENA_MAX_POOLS) */
  int data_pool_count;
  int data_pool_cap;
  size_t first_pool_cap;  /* 0 = 64 KiB。小さいゾーンは読み込み前にファイルの大きさから決める */
  size_t pool_bytes;      /* the bytes of all the data pools (the size of an IXFR difference's arena: zone memory accounting) */
  size_t current_pool_cap;
  size_t current_pool_idx;
  /* 読み込んだファイルの本文 (レコードの文字列はこの中を指す)。file_buf_cap 個まで (最大 32) */
  char **file_bufs;
  char **display_bufs;
  char **file_paths;      // file_bufs[i] に対応する解決済み絶対パス
  int file_buf_count;
  int file_buf_cap;
  size_t read_line;       /* while a text is parsed: the line (0: none) and the file of the record that is read (dns_record_t.line, file_no) */
  uint16_t read_file;
  int *hash_table;
  size_t hash_size;
  dns_record_t **nsec_records;
  size_t nsec_count;
  nsec3_chain_t *nsec3_chains;         /* built by build_zone_index(); entries point into nsec3_entries */
  size_t nsec3_chain_count;
  nsec3_index_entry_t *nsec3_entries;
  nsec3_params_t nsec3_active;         /* built by build_zone_index() */
  char **sorted_unique_names;
  size_t sorted_unique_count;
  bool is_tinydns_format; /* parse_tinydns_data()が呼ばれたzone_arenaでのみtrue */
  tinydns_location_entry_t *locations; /* NULL可 */
  int location_count;
  ecs_tag_def_t *bind_location_tags;      /* $LOCATION-TAG / AXFR復元用 */
  int bind_location_tag_count;
  ecs_tag_def_t *bind_ecs_tags;           /* $ECS-SUBNET-TAG / AXFR復元用 */
  int bind_ecs_tag_count;
  char **bind_ecs_trusted_resolvers;      /* AXFR(拡張モード)で受信した値、NULL可 */
  int bind_ecs_trusted_resolver_count;
  acl_entry_t *bind_ecs_trusted_resolvers_parsed;
  /* S5 B-3: image / glue / rcache_ok / generation (what a published version keeps) are the members of `ver` above.
   * S2: glue lists the targets whose sibling zones' addresses an answer may use (NULL = none); after the version is
   * published only the control thread writes it. zone_image_freeze() makes image just before publishing. */
} zone_arena_t;

#define ZONE_ARENA_MAX_POOLS 128
#define ZONE_ARENA_MAX_FILES 32
/* file を arena に登録する ($INCLUDE を含め最大 ZONE_ARENA_MAX_FILES)。失敗は -1 (呼び出し側が buf 等を解放) */
int zone_arena_add_file(zone_arena_t *arena, char *buf, char *display, char *path);
/* グルーを含めたゾーンのデータの版 (応答キャッシュの鍵) */
static inline uint64_t zone_arena_data_generation(const zone_version_t *version) {
  return atomic_load_explicit((_Atomic uint64_t *)&version->generation, memory_order_acquire);
}

/* $GENERATE: at most ZONE_GENERATE_PER_DIRECTIVE_MAX records per statement and ZONE_GENERATE_TOTAL_MAX for the whole zone (its $INCLUDE
 * files too).  BIND 9.20 has neither bound (only max-records); without them a small file could ask for 10^9 records. */
#define ZONE_GENERATE_PER_DIRECTIVE_MAX 100000u
#define ZONE_GENERATE_TOTAL_MAX 1000000u
/* the longest $LOCATION-TAG / $ECS-SUBNET-TAG name (and the name of $LOCATION / $ECS-SUBNET): 63 characters, as the database reader
 * (pdns_zone_add_tags()) and the zone image take it; a longer one is a zone file error */
#define ZONE_TAG_NAME_MAX 63
/* parse_zone_fast() and parse_tinydns_data() refuse a buffer that holds a NUL byte in its first len bytes ("the zone file contains a NUL
 * byte"): the text after it would otherwise be lost without a word.  Pass the length of the text as read, not strlen().
 * zone_text_has_nul(): that check (true = a NUL, the error is in ctx->err_out). */
bool zone_text_has_nul(const char *buf, size_t len, parse_context_t *ctx);
int parse_zone_fast(char *buf, size_t len, zone_arena_t *arena, parse_context_t *ctx);
int parse_tinydns_data(char *buf, size_t len, zone_arena_t *arena, parse_context_t *ctx);
dns_record_t *arena_alloc_record(zone_arena_t *arena, parse_context_t *ctx, const char *err_pos, const char *buf);
dns_record_t *dns_records_grow(dns_record_t *old, size_t cap, size_t new_cap);
/* S5: rec->rdata[] を n 個ぶん arena に取る (rdata[i] への代入より前に呼ぶ)。失敗は false。rdata[] は 0 で埋める。rdata_count は呼び出し側が設定する */
bool arena_record_alloc_rdata(zone_arena_t *arena, dns_record_t *rec, int n);
void zone_arena_init(zone_arena_t *arena);
void zone_arena_destroy(zone_arena_t *arena);
/* S5 B-2: free the builder side of an arena once its image is made: records, data pools, indexes, zone level tables and
 * the kept zone file text. image, glue, rcache_ok and generation are kept. */
void zone_arena_free_builder(zone_arena_t *arena);
void zone_arena_free_include_buffers(zone_arena_t *arena);
/* build_zone_response_cache() is declared in dns_server_internal.h (it takes the zone entry) */
/* 0.7 (store S2): a published version whose image is not a malloc block: it points into a mapped store segment (MAP) or is the buffer the
 * store read (COPY).  image_bytes is what the version counts for the image in memory-limit (the mapped bytes, or the heap block); image_free(ref)
 * is called when the version is freed (zone_version_free(): after its grace period, so a reader never sees the segment go) and gives the image back.
 * NULL on out of memory; image is then still the caller's. */
zone_version_t *zone_version_new_ext(struct zone_image_s *image, size_t image_bytes, void (*image_free)(void *ref), void *ref);
/* Frees the image, the glue block and the version itself (a version that is not heap, e.g. a test's arena, is left alone). */
void zone_version_free(zone_version_t *ver);
/* What a zone entry points to before its first publish: no image, never freed. */
extern zone_version_t zone_version_empty;
void *arena_alloc(zone_arena_t *arena, size_t size);
char *arena_strdup(zone_arena_t *arena, const char *str);
/* RFC 2181 s5.2 / RFC 4035 s2.2: harmonize_ttls=true normalizes RRset TTLs. */
void zone_arena_shrink_records(zone_arena_t *arena);
/* (sorted_unique_names of an index before, or of zone_image_thaw(), are taken for the order of the names that are still there; the strings they point to must be there too) */
int build_zone_index(zone_arena_t *arena, bool harmonize_ttls);
/* Frees the lookup indexes build_zone_index() allocates besides the hash table (NSEC, NSEC3, sorted names). */
void zone_arena_free_sorted_indexes(zone_arena_t *arena);
/* RFC 5155 §3.2 / §4.2: algorithm, iterations and salt of an NSEC3 or NSEC3PARAM record (text RDATA fields 0, 2
 * and 3). false when the record has fewer fields or a number is out of range. */
bool nsec3_rdata_params(const dns_record_t *rec, uint8_t *algorithm, uint16_t *iterations, const char **salt);
/* The chain of `arena` with the parameters of the NSEC3PARAM (or NSEC3) record `param`, or NULL. */
const nsec3_chain_t *zone_find_nsec3_chain(const zone_arena_t *arena, const dns_record_t *param);
/* Hex text to octets without truncation: 0 for "", "-" or NULL; (size_t)-1 for an odd number of digits, a character
 * that is not a hex digit, or more than max_out octets. */
size_t hex_to_bytes(const char *hex, uint8_t *out, size_t max_out);
/* RFC 1034 s4.2: drop records whose owner is not at or below apex (call before build_zone_index). */
size_t zone_arena_drop_out_of_zone(zone_arena_t *arena, const char *apex,
                                   void (*report)(const dns_record_t *rec, void *ud), void *ud);
/* X-32: drop records whose RDATA cannot be written in wire format (call before build_zone_index). */
size_t zone_arena_drop_unencodable(zone_arena_t *arena, void (*report)(const dns_record_t *rec, void *ud), void *ud);
/* B8t-1: SOA RRs at the apex of a zone (builder form). A SOA is restricted when it has a tinydns location or time stamp, or a
 * $LOCATION / $ECS-SUBNET tag: some clients do not see it. */
bool dns_record_is_restricted(const dns_record_t *r);
/* B8t-2: do two RRs have the same visibility (the same tinydns location, time stamp and countdown flag, the same $LOCATION and
 * $ECS-SUBNET tags)?  Two unrestricted RRs do.  RRset TTL harmonization (RFC 2181 §5.2) applies among RRs of the same visibility
 * only: the TTL a zone author wrote for an RR that only some clients see is kept. */
bool dns_record_same_visibility(const dns_record_t *a, const dns_record_t *b);
/* The reference SOA of the zone `zone`: the apex SOA (with a complete RDATA) that is not restricted if there is one, else the
 * first in record order; NULL when there is none. Zone-wide values (serial, refresh / retry / expire, EDNS EXPIRE) come from it. */
const dns_record_t *zone_arena_reference_soa(const zone_arena_t *arena, const char *zone);
/* Rules for the SOA RRs of one zone (RFC 2181 §6.1: a zone has one serial; a signature of the SOA RRset would not hold for
 * per-client SOA RRs): all apex SOA RRs have the same serial, and none is restricted or accompanied by another SOA in a
 * zone that holds DNSSEC records (RRSIG, DNSKEY, NSEC, NSEC3). 0 = ok, -1 = the zone must not be loaded (reason in err). */
int zone_arena_check_soa_set(const zone_arena_t *arena, const char *zone, char *err, size_t errlen);
/* The CDS and CDNSKEY RRsets at the apex of a primary zone, as BIND 9.20 dns_zone_cdscheck() judges them when it loads one (named,
 * named-checkzone): every algorithm of a CDS (CDNSKEY) record that is not the delete signal of RFC 8078 section 4 ("0 0 0 00", "0 3 0 AA==")
 * is the algorithm of a DNSKEY record of the apex, and a delete signal is alone in its RRset.  The key tag, digest and key are not compared.
 * 0 = ok, -1 = the zone must not be loaded (reason in err), -2 = out of memory.  *deprecated (may be NULL) gets bit 0 for a CDS of digest
 * type 1 (SHA-1) and bit 1 for one of type 3 (GOST), which BIND logs as "deprecated CDS digest type".  Allocates: load path only. */
#define ZONE_CDS_DEPRECATED_SHA1 0x1u
#define ZONE_CDS_DEPRECATED_GOST 0x2u
int zone_arena_check_cds(const zone_arena_t *arena, const char *zone, unsigned *deprecated, char *err, size_t errlen);
/* The size limits of a zone (BIND 9.20 max-records, max-records-per-type, max-types-per-name, max-zone-ttl); 0 = no limit.  max_zone_ttl is for
 * primary zones (a TTL above it fails the load).  zone_arena_check_limits(): 0 = ok, -1 = the zone must not be loaded (reason in err: a limit, or no
 * memory to check it).  max_records counts an RR that the zone holds twice once (RFC 2181 section 5; BIND: the size of the database), max_per_type each
 * time (BIND: before it drops the copies).  max_per_type and max_types_per_name need the index (build_zone_index()).  Allocates: load path only. */
int zone_arena_check_limits(const zone_arena_t *arena, const zone_limits_t *lim, char *err, size_t errlen);
bool compare_records(const dns_record_t *a, const dns_record_t *b, bool ignore_ttl);
/* the class of a record on the wire (compare_records() does not look at it) */
uint16_t dns_record_class(const dns_record_t *rec);
/* a keyed hash of all that compare_records() looks at but the TTL: two records it calls equal have one value.  false: out of memory */
bool dns_record_same_hash(const dns_record_t *r, uint64_t *out);
bool record_exists_in_arena(zone_arena_t *arena, const dns_record_t *target);
uint32_t calc_fnv1a_str(const char *str);
uint32_t calc_fnv1a_strn(const char *str, size_t len);
/* the keyed hash of the tables of a build (M6): the text without ASCII case and without a final root dot, h before it */
uint64_t zone_build_hash(const char *s, uint64_t h);
uint64_t zone_build_hash_data(const void *p, size_t len, uint64_t h);      /* the same for octets, as they are */
/* the head of the chain of an owner name in the arena's hash table (build_zone_index()).  Everything that fills or walks the table goes through here;
 * both forms of a name, with the final root dot and without, are in one chain. */
static inline int *zone_arena_slot(const zone_arena_t *a, const char *name) { return &a->hash_table[zone_build_hash(name, 0) & (a->hash_size - 1)]; }

#define FNV1A_WILDCARD_PREFIX_HASH 0x23de6ae9u

static inline uint32_t calc_fnv1a_continue(uint32_t hash, const char *str) {
    for (const char *p = str; *p; p++) {
        uint8_t c = (uint8_t)*p;
        if (c >= 'A' && c <= 'Z')
            c |= 0x20;
        hash ^= c;
        hash *= 16777619u;
    }
    return hash;
}
/* name の末尾ドットを付け外しした形のハッシュ (レコード名と参照先の名前で末尾ドットの有無が
 * 違っても同じバケットを引くため)。末尾の '.' がエスケープされたもの ("a\.") はラベルの一部。
 * 一時バッファを使わない。 */
static inline uint32_t calc_fnv1a_other_root_form(const char *name) {
    size_t len = strlen(name);
    size_t bare = dns_name_len_no_root(name, len);
    return (bare != len) ? calc_fnv1a_strn(name, bare) : calc_fnv1a_continue(calc_fnv1a_str(name), ".");
}
int validate_zone_dname(zone_arena_t *arena, parse_error_t *err);
int validate_zone_name_lengths(zone_arena_t *arena, parse_error_t *err);
/* 0.8: a CNAME beside other data (RFC 1034 3.6.2).  dns_type_beside_cname(): the types that may stand there.  dns_rr_vis_t: which clients see a record, and when (a zone without locations, tags and time stamps: zeros) */
typedef struct { char loc[2]; const char *tag[2]; /* $LOCATION, $ECS-SUBNET */ int64_t ttd; bool countdown; } dns_rr_vis_t;
bool dns_type_beside_cname(uint16_t type);
/* a tinydns record whose end is over (zone_image_rr_valid()): no client sees it any more, so it stands beside nothing.  What is good at one time stays so: records only end, those that are still to come count from the start */
static inline bool dns_rr_vis_over(int64_t ttd, bool countdown, int64_t now) { return countdown && ttd != 0 && ttd < now; }
bool dns_rr_vis_meet(const dns_rr_vis_t *a, const dns_rr_vis_t *b);
int dns_cname_conflict(const dns_rr_vis_t *c, size_t nc, const dns_rr_vis_t *o, size_t no, size_t *oi);
int zone_cname_conflict_next(const zone_arena_t *arena, uint8_t **done, size_t *i, size_t *other);
int validate_zone_cname(const zone_arena_t *arena, parse_error_t *err, char *detail, size_t detail_cap);
/* B9a: ALIAS / LUA rules (RDATA, ALIAS beside A/AAAA, ALIAS beside DNSSEC records); -1 with the reason in detail (err->error_message points to it) */
int validate_zone_pdns_types(const zone_arena_t *arena, parse_error_t *err, char *detail, size_t detail_cap);
/* The structure of the RDATA of text records (dns_rdata_structure_check() on the record written in wire form): the rule a
 * "\#" record, a tinydns ':' line and a record from the wire are held to at the point they come in.  A zone that breaks it
 * is not published (zone_image_freeze(), every source); -1 with the record and the reason in detail.  The record level:
 * true when r breaks it (*kind, *why), buf (cap >= 65535) is scratch; records with RDATA octets and types without rules
 * are not looked at. */
int validate_zone_rdata(const zone_arena_t *arena, parse_error_t *err, char *detail, size_t detail_cap);
/* The reason a text record cannot be encoded, in the words of the rules of karicheck zone ("SRV priority '70000' out of range (0-65535) ..."): set by dns_zone_lint.c when a
 * program links it (karicheck, karidns-dbloader, karidns-zone); NULL in the server, which says only that the RDATA does not fit.  Returns false when no rule names a reason. */
extern bool (*zone_unencodable_explainer)(const dns_record_t *rec, char *out, size_t cap);
bool zone_record_rdata_fault(const dns_record_t *r, uint8_t *buf, size_t cap, dns_rdata_fault_t *kind, const char **why);
/* the RDATA rules of PowerDNS ALIAS (one uncompressed domain name filling the RDATA) and LUA (a 16-bit type and character-strings), also checked on a zone image (dns_zone_image.c) */
bool pdns_alias_rdata_ok(const uint8_t *rd, size_t len);
bool pdns_lua_rdata_ok(const uint8_t *rd, size_t len);
/* The largest NSEC3 iteration count a query hashes with (RFC 9276 s3.2), the same for a zone file, a transfer, a database zone and a presigned
 * zone.  A zone with NSEC3PARAM or NSEC3 RRs above it loads (as in BIND 9.20); select_nsec3_params() does not use such an NSEC3PARAM, and a zone
 * image whose NSEC3 parameters are above it is refused (zone_image_validate()), so the query-time hashing never sees more. */
#define ZONE_MAX_NSEC3_ITERATIONS 150u
void free_ecs_tags_array(ecs_tag_def_t *tags, int count);
ecs_tag_def_t *clone_ecs_tags_array(const ecs_tag_def_t *src, int count);
#ifndef _WIN32
/* The text of the file a tool's $INCLUDE names (karicheck, karidns-zone): the checks of the server's reader (server_load_file_cb in
 * dns_snapshot_rcu.c).  A symbolic link as the last component is not followed, a FIFO does not block, only a regular file of at most max
 * bytes is read, and a short read fails.  A file that holds a NUL byte is refused too (errno EILSEQ; the parser
 * says so).  NULL on any failure, else malloc'ed text with a NUL after it. */
char *zone_read_include_file(const char *path, size_t max, dev_t *out_dev, ino_t *out_ino);
#endif
/* the size limit of an $INCLUDE file in the tools: the server's (KARIDNS_MAX_CONFIG_FILE_SIZE in dns_config_parser.h) */
#define ZONE_INCLUDE_MAX_BYTES ((size_t)256 * 1024 * 1024)

#endif
