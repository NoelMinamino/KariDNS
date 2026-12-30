#include "dns_zone_parser.h"
#include "dns_long_work.h"
#include "dns_utils.h"
#include "dns_diag.h"   /* the codes only (dns_diag_code_t): parse_error_t.diag_code */
#include "dns_siphash.h"
#include <ctype.h>
#include <stdatomic.h>
#ifdef __linux__
#include <sys/random.h>
#endif

/* Unescape a master-file string in place.  NULL = done, else why it cannot be kept: RFC 1035 5.1 \DDD is a decimal number 000-255, so
 * \300 is no octet (it used to lose its backslash and keep "300"; BIND reports a bad escape), and \000 would end a NUL-terminated string at
 * that octet (review low L4 dns_zone_parser.c [4]).  allow_nul: the caller keeps the length (*outlen, the octets before the final NUL) and
 * handles the NUL octets, as the character-strings of a TXT record do (RFC 1035 3.3.14: any octet); otherwise \000 is the error. */
static const char *unescape_string_in_place(char *str, bool allow_nul, size_t *outlen) {
    if (outlen) *outlen = 0;
    if (!str) return NULL;
    char *read = str;
    char *write = str;
    const char *why = NULL;
    while (*read) {
        if (*read == '\\' && *(read + 1)) {
            read++;
            // RFC 1035 §5.1: \DDD は 000 から 255 までの 10 進数 3 桁
            if (isdigit((unsigned char)*read) &&
                isdigit((unsigned char)*(read+1)) &&
                isdigit((unsigned char)*(read+2))) {

                int val = (*read - '0') * 100 + (*(read+1) - '0') * 10 + (*(read+2) - '0');
                read += 3;
                if (val > 255) {
                    if (!why) why = "bad escape: \\DDD is a decimal number from 000 to 255";
                } else if (val == 0 && !allow_nul) {
                    if (!why) why = "\\000 (a NUL octet) cannot be held in this field";
                } else {
                    *write++ = (char)val;
                }
                continue;
            }
            *write++ = *read++;
        } else {
            *write++ = *read++;
        }
    }
    if (outlen) *outlen = (size_t)(write - str);
    *write = '\0';
    return why;
}

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <errno.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#define LOG_EMERG   0
#define LOG_ALERT   1
#define LOG_CRIT    2
#define LOG_ERR     3
#define LOG_WARNING 4
#define LOG_NOTICE  5
#define LOG_INFO    6
#define LOG_DEBUG   7
#define syslog(prio, ...) ((void)0)
#else
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "dns_log.h"
#include <strings.h>
#include <fcntl.h>
#include <sys/stat.h>
#endif

#define IS_SPACE(c) ((c) == ' ' || (c) == '\t')
#define IS_NEWLINE(c) ((c) == '\n' || (c) == '\r')
#define MAX_FIELDS 512


void *arena_alloc(zone_arena_t *arena, size_t size) {
  // 追加: sizeそのものへの上限、および加算オーバーフローチェック
  if (size == 0 || size > (64 * 1024 * 1024)) return NULL; // 単一アロケーション上限
  if (arena->current_pool_idx > SIZE_MAX - size) return NULL; // 加算オーバーフロー防止

  // 16バイトアライメント (max_align_t 相当) を確保
  size_t aligned_idx = (arena->current_pool_idx + 15) & ~(size_t)15;
  if (aligned_idx < arena->current_pool_idx) return NULL;
  size_t aligned_size = (size + 15) & ~(size_t)15;
  if (aligned_size < size) return NULL;
  if (aligned_idx > SIZE_MAX - aligned_size) return NULL;

  if (aligned_idx + aligned_size > arena->current_pool_cap ||
      arena->data_pool_count == 0) {
    if (arena->data_pool_count >= ZONE_ARENA_MAX_POOLS)
      return NULL;
    if (arena->data_pool_count >= arena->data_pool_cap) {
      int cap = arena->data_pool_cap ? arena->data_pool_cap * 2 : 4;
      if (cap > ZONE_ARENA_MAX_POOLS) cap = ZONE_ARENA_MAX_POOLS;
      char **pools = realloc(arena->data_pools, (size_t)cap * sizeof(*pools));
      if (!pools) return NULL;
      arena->data_pools = pools;
      arena->data_pool_cap = cap;
    }
    /* review zone_parser [1]: the new size is stored only once the pool is there: after a failed malloc the arena
     * keeps the old pool and its size, so a later small allocation does not write past it */
    size_t new_cap = arena->current_pool_cap;
    if (arena->data_pool_count == 0)
      new_cap = arena->first_pool_cap ? arena->first_pool_cap : 64 * 1024;
    else if (arena->first_pool_cap && arena->data_pool_count < 4)
      /* S4: 最初のプールを見積もったときは、少し足りなかった分を半分の大きさで足す (倍にすると
       * 小さいゾーンの多くで半分が空く)。見積もりが大きく外れたら倍に戻る */
      new_cap = arena->first_pool_cap / 2 > 1024 ? arena->first_pool_cap / 2 : 1024;
    else {
      new_cap *= 2;
      if (new_cap > 64 * 1024 * 1024)
        new_cap = 64 * 1024 * 1024;
    }
    if (aligned_size > new_cap) {
      if (aligned_size > SIZE_MAX - 1024 * 1024) return NULL;
      new_cap = aligned_size + (1024 * 1024);
    }
    arena->data_pools[arena->data_pool_count] = malloc(new_cap);
    if (!arena->data_pools[arena->data_pool_count])
      return NULL;
    arena->current_pool_cap = new_cap;
    arena->pool_bytes += arena->current_pool_cap;
    aligned_idx = 0;
    arena->data_pool_count++;
  }
  void *ptr =
      &arena->data_pools[arena->data_pool_count - 1][aligned_idx];
  arena->current_pool_idx = aligned_idx + aligned_size;
  return ptr;
}

char *arena_strdup(zone_arena_t *arena, const char *str) {
  if (!str)
    return NULL;
  size_t len = strlen(str);
  char *dup = arena_alloc(arena, len + 1);
  if (dup) {
    memcpy(dup, str, len);
    dup[len] = '\0';
  }
  return dup;
}

bool compare_records(const dns_record_t *a, const dns_record_t *b, bool ignore_ttl) {
  if (a->type_code != b->type_code) return false;
  if ((a->name == NULL) != (b->name == NULL)) return false;
  if (a->name && b->name && strcasecmp(a->name, b->name) != 0) return false;
  if (!ignore_ttl) {
    if ((a->ttl == NULL) != (b->ttl == NULL)) return false;
    if (a->ttl && b->ttl && strcmp(a->ttl, b->ttl) != 0) return false;
  }
  if (a->tinydns_ttd != b->tinydns_ttd) return false;
  if (a->tinydns_ttl_countdown != b->tinydns_ttl_countdown) return false;
  if (a->tinydns_loc[0] != b->tinydns_loc[0] || a->tinydns_loc[1] != b->tinydns_loc[1]) return false;
  if ((a->ecs_subnet_tag == NULL) != (b->ecs_subnet_tag == NULL)) return false;
  if (a->ecs_subnet_tag && b->ecs_subnet_tag && strcasecmp(a->ecs_subnet_tag, b->ecs_subnet_tag) != 0) return false;
  if ((a->bind_location_tag == NULL) != (b->bind_location_tag == NULL)) return false;
  if (a->bind_location_tag && b->bind_location_tag && strcasecmp(a->bind_location_tag, b->bind_location_tag) != 0) return false;
  /* 同じ表現で同じ値なら等しい (よくある場合はここで終わる) */
  bool same_text = (a->rdata_count == b->rdata_count && a->generic_len == b->generic_len);
  for (int i = 0; same_text && i < a->rdata_count; i++) {
    if ((a->rdata[i] == NULL) != (b->rdata[i] == NULL)) same_text = false;
    else if (a->rdata[i] && b->rdata[i] && strcmp(a->rdata[i], b->rdata[i]) != 0) same_text = false;
  }
  if (same_text && a->generic_len > 0 && memcmp(a->generic_data, b->generic_data, a->generic_len) != 0) same_text = false;
  if (same_text) return true;
  /* X-16, X-25: RFC 2136 §1.1.1 (RR は RDATA が等しければ等しい)、§1.1.2 (名前は RFC 1035 §2.3.3 のとおり
   * 大文字小文字を区別しない)。テキスト (ゾーンファイル) とワイヤ (転送、UPDATE) の表現の違い、数値の書き方、
   * 名前の大文字小文字に依らないよう、RFC 4034 §6.2 の正規形の RDATA で比べる (BIND の dns_rdata_compare()
   * と同じく、一覧に無い型の名前は区別する)。 */
  /* review dns_zone_parser.c [16]: small buffers first (nearly every RDATA fits); only a record that does not fit them is
   * compared in 2 x 64 KiB taken from the heap (not the stack: this runs inside long loops of the transfer and UPDATE code) */
  uint8_t sa[512], sb[512];
  long la = dns_record_canonical_rdata(a, sa, sizeof(sa));
  long lb = la >= 0 ? dns_record_canonical_rdata(b, sb, sizeof(sb)) : -1;
  if (la >= 0 && lb >= 0) return lb == la && memcmp(sa, sb, (size_t)la) == 0;
  uint8_t *wa = malloc(2 * 65535);
  if (!wa) return false;
  uint8_t *wb = wa + 65535;
  bool eq = false;
  la = dns_record_canonical_rdata(a, wa, 65535);
  if (la >= 0) {
    lb = dns_record_canonical_rdata(b, wb, 65535);
    eq = lb == la && memcmp(wa, wb, (size_t)la) == 0;
  }
  free(wa);
  return eq;
}

uint16_t dns_record_class(const dns_record_t *rec) {
  if (rec->class_val) return rec->class_val;
  if (rec->class_str) {
    if (strcasecmp(rec->class_str, "CH") == 0) return 3;
    if (strcasecmp(rec->class_str, "NONE") == 0) return 254;
    if (strcasecmp(rec->class_str, "ANY") == 0) return 255;
  }
  return 1;
}

bool dns_record_same_hash(const dns_record_t *r, uint64_t *out) {
  uint8_t small[512], *buf = small;
  long len = dns_record_canonical_rdata(r, small, sizeof(small));
  if (len < 0) {
    buf = malloc(65535);
    if (!buf) return false;
    len = dns_record_canonical_rdata(r, buf, 65535);
  }
  const uint64_t w[3] = { (uint64_t)r->type_code << 32 | (uint64_t)(uint8_t)r->tinydns_loc[0] << 16 | (uint64_t)(uint8_t)r->tinydns_loc[1] << 8 | (r->tinydns_ttl_countdown ? 1 : 0), (uint64_t)r->tinydns_ttd,
                          (uint64_t)len };
  uint64_t h = zone_build_hash(r->name, 0);
  if (r->ecs_subnet_tag) h = zone_build_hash(r->ecs_subnet_tag, h ^ 1);
  if (r->bind_location_tag) h = zone_build_hash(r->bind_location_tag, h ^ 2);
  h = zone_build_hash_data(w, sizeof(w), h);
  if (len > 0) h = zone_build_hash_data(buf, (size_t)len, h);
  for (int k = 0; len < 0 && k < r->rdata_count; k++)            /* (RDATA that cannot be encoded: only the same text is equal) */
    if (r->rdata[k]) h = zone_build_hash(r->rdata[k], h);
  if (buf != small) free(buf);
  *out = h;
  return true;
}

bool record_exists_in_arena(zone_arena_t *arena, const dns_record_t *target) {
  if (!arena->hash_table) return false;
  if (!target->name) return false;
  for (int i = *zone_arena_slot(arena, target->name); i != -1; i = arena->records[i].next_record) {
    if (compare_records(&arena->records[i], target, false)) return true;
  }
  return false;
}

static char *expand_domain_name_raw(char *name, const char *origin,
                                    zone_arena_t *arena) {
  if (!name)
    return name;
  size_t n_len = strlen(name);
  if (n_len > 0 && name[n_len - 1] == '.') {
    // Check if the dot is escaped by counting preceding backslashes
    int bs_count = 0;
    for (int i = (int)n_len - 2; i >= 0 && name[i] == '\\'; i--) {
        bs_count++;
    }
    if (bs_count % 2 == 0) {
        return name; // FQDN
    }
  }
  if (strcmp(name, "@") == 0) {
    if (!origin)
      return name;
    size_t o_len = strlen(origin);
    if (dns_name_len_no_root(origin, o_len) != o_len)   /* ("a\." ends in a label byte, not in the root: it gets its final dot) */
      return (char *)origin;
    char *fqdn = (char *)arena_alloc(arena, o_len + 2);
    if (!fqdn)
      return NULL;
    memcpy(fqdn, origin, o_len);
    fqdn[o_len] = '.';
    fqdn[o_len + 1] = '\0';
    return fqdn;
  }
  if (!origin || strcmp(origin, ".") == 0 || origin[0] == '\0') {
    char *fqdn = (char *)arena_alloc(arena, n_len + 2);
    if (!fqdn)
      return NULL;
    memcpy(fqdn, name, n_len);
    fqdn[n_len] = '.';
    fqdn[n_len + 1] = '\0';
    return fqdn;
  }
  size_t o_len = strlen(origin);
  bool origin_has_dot = false;
  if (o_len > 0 && origin[o_len - 1] == '.') {
      int bs_count = 0;
      for (int i = (int)o_len - 2; i >= 0 && origin[i] == '\\'; i--) {
          bs_count++;
      }
      if (bs_count % 2 == 0) {
          origin_has_dot = true;
      }
  }
  size_t total_len = n_len + 1 + o_len + (origin_has_dot ? 0 : 1);
  char *fqdn = (char *)arena_alloc(arena, total_len + 1);
  if (!fqdn)
    return NULL;
  memcpy(fqdn, name, n_len);
  fqdn[n_len] = '.';
  memcpy(fqdn + n_len + 1, origin, o_len);
  if (!origin_has_dot)
    fqdn[n_len + 1 + o_len] = '.';
  fqdn[total_len] = '\0';
  return fqdn;
}

/* origin を補った名前を、クエリ名・転送で受けた名前と同じ正規形 (dns_wire.h) にする (R-29)。
 * RFC 1035 §5.1: \X と \DDD はそのオクテットを表す。"sp\032ace" と "c\(p" はそれぞれ
 * "sp\032ace"、"c(p" に、"\065bc" は "Abc" になる。正規化できない名前 (不正なエスケープ、
 * 空ラベル、長すぎる名前) はそのまま返し、validate_domain_name_length() がエラーにする。
 * NULL: out of memory.  The caller fails the load: a relative name is never used as it is written. */
static char *expand_domain_name(char *name, const char *origin, zone_arena_t *arena) {
  char *fqdn = expand_domain_name_raw(name, origin, arena);
  if (!fqdn || strcmp(fqdn, "@") == 0) return fqdn;
  char norm[DNS_NAME_TEXT_SIZE];
  size_t n = dns_name_normalize(fqdn, norm, sizeof(norm));
  if (n == (size_t)-1 || strcmp(norm, fqdn) == 0) return fqdn;
  char *copy = (char *)arena_alloc(arena, n + 1);
  if (!copy) return NULL;
  memcpy(copy, norm, n + 1);
  return copy;
}

// RFC 1035 §3.1: 各ラベルは63オクテット以下、ドメイン名全体は255オクテット以下を検証
static bool validate_domain_name_length(const char *fqdn, parse_error_t *err_out,
                                        const char *field_pos_in_buf, const char *buf) {
    if (!fqdn) return true;
    size_t total_wire_len = 1; // 終端の0バイト分
    size_t label_len = 0;
    for (const char *p = fqdn; *p; p++) {
        if (*p == '\\') {
            if (*(p + 1) != '\0') {
                if (isdigit((unsigned char)*(p + 1)) &&
                    isdigit((unsigned char)*(p + 2)) &&
                    isdigit((unsigned char)*(p + 3))) {
                    p += 3;
                } else {
                    p++;
                }
            }
            label_len++;
            total_wire_len++;
            continue;
        }
        if (*p == '.') {
            if (label_len > 63) {
                if (err_out) {
                    err_out->error_message = "Domain name label exceeds 63 octets (RFC 1035 §3.1)";
                    if (buf && field_pos_in_buf) err_out->error_offset = (size_t)(field_pos_in_buf - buf);
                    err_out->token_length = label_len;
                }
                return false;
            }
            if (label_len > 0) {
                total_wire_len += 1; // ラベル長バイト分
            }
            label_len = 0;
            continue;
        }
        label_len++;
        total_wire_len++;
    }
    if (label_len > 63) {
        if (err_out) {
            err_out->error_message = "Domain name label exceeds 63 octets (RFC 1035 §3.1)";
            if (buf && field_pos_in_buf) err_out->error_offset = (size_t)(field_pos_in_buf - buf);
            err_out->token_length = label_len;
        }
        return false;
    }
    if (label_len > 0) {
        total_wire_len += 1;
    }
    if (total_wire_len > 255) {
        if (err_out) {
            err_out->error_message = "Domain name exceeds 255 octets total (RFC 1035 §3.1)";
            if (buf && field_pos_in_buf) err_out->error_offset = (size_t)(field_pos_in_buf - buf);
            err_out->token_length = strlen(fqdn);
        }
        return false;
    }
    /* 長さ以外の理由で正規形にできない名前 (RFC 1035 §5.1 の \DDD が 255 を超える、
     * 末尾の '\'、空ラベル "a..b") も、ワイヤ形式に書けないのでロード時に弾く。 */
    char norm[DNS_NAME_TEXT_SIZE];
    if (strcmp(fqdn, "@") != 0 && dns_name_normalize(fqdn, norm, sizeof(norm)) == (size_t)-1) {
        if (err_out) {
            err_out->error_message = "Invalid domain name (bad escape or empty label, RFC 1035 §5.1)";
            if (buf && field_pos_in_buf) err_out->error_offset = (size_t)(field_pos_in_buf - buf);
            err_out->token_length = strlen(fqdn);
        }
        return false;
    }
    return true;
}

#include <limits.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* Lexical normalization of a path into out: "." and empty components and "x/.." pairs are removed.  An absolute path whose ".." would
 * climb above "/" is refused (false).  A relative path keeps the ".." it cannot collapse; an empty relative result is ".".  No
 * symbolic link is looked at: the $INCLUDE ranges are decided on the text (the loader opens the last component with O_NOFOLLOW). */
#define INCLUDE_PATH_COMPONENTS_MAX 256
static bool include_path_normalize(const char *in, char *out, size_t cap) {
    const char *comp[INCLUDE_PATH_COMPONENTS_MAX];
    size_t clen[INCLUDE_PATH_COMPONENTS_MAX];
    size_t n = 0;
    bool is_abs = in[0] == '/';
    const char *p = in;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *e = p;
        while (*e && *e != '/') e++;
        size_t cl = (size_t)(e - p);
        if (cl == 1 && p[0] == '.') {
            /* nothing */
        } else if (cl == 2 && p[0] == '.' && p[1] == '.') {
            if (n > 0 && !(clen[n - 1] == 2 && comp[n - 1][0] == '.' && comp[n - 1][1] == '.')) {
                n--;
            } else if (is_abs) {
                return false;
            } else {
                if (n >= INCLUDE_PATH_COMPONENTS_MAX) return false;
                comp[n] = p; clen[n++] = cl;
            }
        } else {
            if (n >= INCLUDE_PATH_COMPONENTS_MAX) return false;
            comp[n] = p; clen[n++] = cl;
        }
        p = e;
    }
    size_t o = 0;
    if (is_abs) {
        if (cap < 2) return false;
        out[o++] = '/';
    }
    for (size_t i = 0; i < n; i++) {
        if (o + clen[i] + 2 > cap) return false;
        if (i > 0) out[o++] = '/';
        memcpy(out + o, comp[i], clen[i]);
        o += clen[i];
    }
    if (o == 0) {
        if (cap < 2) return false;
        out[o++] = '.';
    }
    out[o] = '\0';
    return true;
}

/* Is the normalized path inside the tree of the normalized directory root (or equal to it)?  Both absolute, or both relative. */
static bool include_path_within(const char *path, const char *root) {
    bool pabs = path[0] == '/', rabs = root[0] == '/';
    if (pabs != rabs) return false;
    if (strcmp(root, ".") == 0)        /* the working directory: any relative path that does not climb out of it */
        return !(path[0] == '.' && path[1] == '.' && (path[2] == '\0' || path[2] == '/'));
    size_t rl = strlen(root);
    /* "/" as a root is only the files directly in it: the server cannot open directories below "/" (dir_fd_cache_add_root() does not
     * make "/" a root), so a zone file in "/" does not make the whole file system an $INCLUDE range */
    if (strcmp(root, "/") == 0) return strchr(path + 1, '/') == NULL;
    return strncmp(path, root, rl) == 0 && (path[rl] == '\0' || path[rl] == '/');
}

/* The file an $INCLUDE names, or NULL with the reason in ctx->err_out.
 * BIND 9.20 ARM 3.5.5.3: "The filename can be an absolute path, or a relative path"; a relative one is read from named's working directory,
 * which is options { directory } (ctx->directory); without it the directory of the zone file (ctx->base_dir) is used, as always.
 * The Backend runs in capability mode and can open files only below directories that were opened at startup: the directory of the zone
 * file and options { directory }.  An absolute path, or one that leaves the base through "..", is accepted only if the normalized path
 * stays inside one of those two trees; the same rule applies in karicheck so that it gives the same verdict as the server. */
static char *resolve_include_path(const parse_context_t *ctx, const char *path) {
    parse_error_t *err = ctx->err_out;
    if (path[0] == '\0') {
        if (err) err->error_message = "$INCLUDE requires a filename";
        return NULL;
    }
    char raw[PATH_MAX], norm[PATH_MAX], root1[PATH_MAX], root2[PATH_MAX];
    bool inside = false;
    const char *base = ctx->directory && ctx->directory[0] ? ctx->directory : ctx->base_dir;
    if (path[0] == '/') {
        if (snprintf(raw, sizeof(raw), "%s", path) >= (int)sizeof(raw)) goto too_long;
    } else {
        if (snprintf(raw, sizeof(raw), "%s/%s", base, path) >= (int)sizeof(raw)) goto too_long;
    }
    if (ctx->include_unrestricted) {
        if (!include_path_normalize(raw, norm, sizeof(norm))) goto too_long;
        return strdup(norm);
    }
    if (include_path_normalize(raw, norm, sizeof(norm))) {
        if (ctx->base_dir && include_path_normalize(ctx->base_dir, root1, sizeof(root1)) && include_path_within(norm, root1))
            inside = true;
        if (!inside && ctx->directory && ctx->directory[0] &&
            include_path_normalize(ctx->directory, root2, sizeof(root2)) && include_path_within(norm, root2))
            inside = true;
    }
    if (!inside) {
        if (err) {
            snprintf(err->detail, sizeof(err->detail),
                     "$INCLUDE '%.200s' is outside the directories opened at startup (zone file dir%s): the sandboxed server can read "
                     "only below them",
                     path, ctx->directory && ctx->directory[0] ? ", directory" : "");
            err->error_message = err->detail;
        }
        return NULL;
    }
    return strdup(norm);
too_long:
    if (err) err->error_message = "$INCLUDE path too long";
    return NULL;
}

#define MAX_INCLUDE_DEPTH 16

/* 1つのゾーンの読み込み中に、$INCLUDE と $GENERATE をまたいで共有する状態。
 * origin だけは $INCLUDE ごとに別 (RFC 1035 §5.1: $INCLUDE は親ファイルの origin を変えない)。 */
typedef struct {
    char **origin_io;
    char **ttl_io;       /* $TTL (RFC 2308 §4)。TTL の無い SOA の MINIMUM もここに入る (BIND と同じ) */
    char **last_ttl_io;  /* 最後に明示された TTL (RFC 1035 §5.1) */
    char **ecs_tag_io;
    char **loc_tag_io;
} zone_parse_state_t;

/* An error in the RFC 3597 generic RDATA of the record whose type token is `type`: the message, and the position of the
 * record in `buf` so that the error is reported at its own line (the other record errors point at the type token). */
static void zone_generic_rdata_error(parse_context_t *ctx, const char *type, const char *buf, const char *msg) {
  if (!ctx || !ctx->err_out) return;
  ctx->err_out->error_message = msg;
  if (type && buf && type >= buf) {
    ctx->err_out->error_offset = (size_t)(type - buf);
    ctx->err_out->token_length = strlen(type);
  }
}

/* An SOA written in the RFC 3597 form ("SOA \# 27 ..."): BIND reads the octets into the record, and it is the same record as the text one.  Here the octets
 * (mname, rname, five 32-bit numbers: RFC 1035 section 3.3.13; no compression in this form, RFC 3597 section 4) become the seven text fields, so that
 * everything that reads the SOA of a zone (serial, timers, lint, UPDATE, transfers) sees the text form. */
static bool zone_generic_soa_to_text(zone_arena_t *arena, dns_record_t *rec) {
  char mn[DNS_NAME_TEXT_SIZE], rn[DNS_NAME_TEXT_SIZE];
  size_t n1 = 0, n2 = 0;
  const uint8_t *d = rec->generic_data;
  if (!d || expand_wire_name_to_buffer(d, rec->generic_len, 0, &n1, mn, sizeof(mn)) < 0 ||
      expand_wire_name_to_buffer(d, rec->generic_len, n1, &n2, rn, sizeof(rn)) < 0 || n2 + 20 != rec->generic_len)
    return false;
  char num[5][16];
  for (int k = 0; k < 5; k++) {
    const uint8_t *q = d + n2 + 4 * k;
    snprintf(num[k], sizeof(num[k]), "%u", ((unsigned)q[0] << 24) | ((unsigned)q[1] << 16) | ((unsigned)q[2] << 8) | q[3]);
  }
  char *f[7] = { arena_strdup(arena, mn), arena_strdup(arena, rn), NULL, NULL, NULL, NULL, NULL };
  for (int k = 0; k < 5; k++) f[2 + k] = arena_strdup(arena, num[k]);
  for (int k = 0; k < 7; k++)
    if (!f[k]) return false;
  if (!arena_record_alloc_rdata(arena, rec, 7)) return false;
  for (int k = 0; k < 7; k++) rec->rdata[k] = f[k];
  rec->rdata_count = 7;
  rec->generic_data = NULL;
  rec->generic_len = 0;
  return true;
}

/* B9a: the PowerDNS record types ALIAS and LUA.  Neither is an IETF type; PowerDNS keeps them as TYPE65401 (ALIAS: RDATA =
 * the target name, uncompressed) and TYPE65402 (LUA: RDATA = the 16-bit type, then the code as <character-string>s) and sends
 * them like that in a zone transfer (design 3.6b), so a zone file written with the mnemonics is turned into exactly that
 * RFC 3597 generic form here.  Both are private use type codes (RFC 6895 section 3.1) of CLASS IN; KariDNS's own Extended
 * AXFR records use the same numbers in CLASS 65302 (DNS_CLASS_KARIDNS_EXT), so everything that tells them apart looks at the
 * pair (type, class).  ALIAS <target> / LUA <type> "<code>" ["<more code>" ...]; names are not compressed (RFC 3597 section 4). */
static int zone_pdns_type_rewrite(dns_record_t *rec, bool is_alias, const char *origin, zone_arena_t *arena,
                                  parse_context_t *ctx, const char *buf) {
  const char *type_src = rec->type;   /* the type token as written (in buf): rec->type is an arena copy once rewritten */
  uint8_t *rd = (uint8_t *)malloc(65536);
  char *hex = NULL;
  const char *why = NULL;
  size_t n = 0;
  if (!rd) {
    zone_generic_rdata_error(ctx, rec->type, buf, "Out of memory");
    return -1;
  }
  if (is_alias) {
    if (rec->rdata_count != 1) {
      why = "ALIAS needs exactly one target name";
    } else {
      char *name = expand_domain_name(rec->rdata[0], origin, arena);
      if (!name) {
        why = "Out of memory";
      } else if (strcmp(name, ".") == 0 || !validate_domain_name_length(name, NULL, NULL, NULL)) {
        why = "ALIAS target is not a valid domain name";
      } else {
        long w = write_uncompressed_name_ext(rd, 0, 256, name, false);
        if (w <= 0) why = "ALIAS target is not a valid domain name";
        else n = (size_t)w;
      }
    }
  } else {
    uint16_t qt = rec->rdata_count >= 2 ? get_type_code(rec->rdata[0]) : 0;
    if (rec->rdata_count < 2) {
      why = "LUA needs a record type and the code as a quoted string";
    } else if (qt == 0 || is_meta_rrtype(qt)) {
      why = "LUA: the first field must be a record type (A, TXT, TYPEnnn, ...)";
    } else {
      rd[n++] = (uint8_t)(qt >> 8);
      rd[n++] = (uint8_t)qt;
      for (int j = 1; j < rec->rdata_count && !why; j++) {
        why = unescape_string_in_place(rec->rdata[j], false, NULL);
        if (why) break;
        size_t len = strlen(rec->rdata[j]);
        size_t off = 0;
        do {                      /* a string longer than 255 octets is cut into <character-string>s, as PowerDNS does */
          size_t chunk = len - off > 255 ? 255 : len - off;
          if (n + 1 + chunk > 65535) { why = "LUA code is too long (RDATA above 65535 octets)"; break; }
          rd[n++] = (uint8_t)chunk;
          memcpy(rd + n, rec->rdata[j] + off, chunk);
          n += chunk;
          off += chunk;
        } while (off < len);
      }
    }
  }
  if (!why) {
    hex = (char *)arena_alloc(arena, n * 2 + 1);
    char *lenstr = (char *)arena_alloc(arena, 8);
    if (!hex || !lenstr || !arena_record_alloc_rdata(arena, rec, 3)) {
      why = "Out of memory";
    } else {
      static const char digits[] = "0123456789abcdef";
      for (size_t i = 0; i < n; i++) {
        hex[2 * i] = digits[rd[i] >> 4];
        hex[2 * i + 1] = digits[rd[i] & 15];
      }
      hex[2 * n] = '\0';
      snprintf(lenstr, 8, "%u", (unsigned)(n & 0xFFFF)); /* n <= 65535 (RDLENGTH) */
      rec->rdata[0] = arena_strdup(arena, "\\#");
      rec->rdata[1] = lenstr;
      rec->rdata[2] = hex;
      rec->rdata_count = 3;
      rec->type = arena_strdup(arena, is_alias ? "TYPE65401" : "TYPE65402");
      if (!rec->rdata[0] || !rec->type) why = "Out of memory";
    }
  }
  free(rd);
  if (why) {
    zone_generic_rdata_error(ctx, type_src, buf, why);
    return -1;
  }
  return 0;
}

static int parse_zone_buffer(char *buf, size_t size, zone_arena_t *arena, parse_context_t *ctx,
                             const zone_parse_state_t *st, bool finalize);

#ifndef _WIN32
/* 0.6.2 (audit M11): karidns-zone import and karicheck read an $INCLUDE with fopen(): a symbolic link was followed, a FIFO blocked the
 * open, and the size had no limit.  The tools now read it the way the server does (server_load_file_cb).  Not called by the server (its
 * Backend opens files only through the directories opened at startup). */
char *zone_read_include_file(const char *path, size_t max, dev_t *out_dev, ino_t *out_ino) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)max) {
        close(fd);
        return NULL;
    }
    size_t len = (size_t)st.st_size, got = 0;
    char *buf = malloc(len + 1);
    if (!buf) {
        close(fd);
        return NULL;
    }
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (got != len) {   /* a short read: a cut file must not be parsed */
        free(buf);
        return NULL;
    }
    if (len > 0 && memchr(buf, '\0', len)) {   /* review Z-2: the parser would stop at it and lose the rest of the file */
        free(buf);
        errno = EILSEQ;
        return NULL;
    }
    buf[len] = '\0';
    if (out_dev) *out_dev = st.st_dev;
    if (out_ino) *out_ino = st.st_ino;
    return buf;
}
#endif

static int process_include(char **fields, int field_idx, zone_arena_t *arena,
                            parse_context_t *ctx, const zone_parse_state_t *st, char *cur_buf) {
    if (!ctx || !ctx->load_file_cb || !ctx->base_dir) {
        if (ctx && ctx->err_out) ctx->err_out->error_message = "$INCLUDE is not available (no file loader configured by the caller)";
        return -1;
    }
    if (field_idx < 2) {
        if (ctx->err_out) ctx->err_out->error_message = "$INCLUDE requires a filename";
        return -1;
    }
    if (ctx->current_depth >= MAX_INCLUDE_DEPTH) {
        if (ctx->err_out) ctx->err_out->error_message = "$INCLUDE nesting too deep";
        return -1;
    }
    if (arena->file_buf_count >= ZONE_ARENA_MAX_FILES) {
        if (ctx->err_out) ctx->err_out->error_message = "Too many $INCLUDE files (max 32)";
        return -1;
    }

    char *resolved = resolve_include_path(ctx, fields[1]);
    if (!resolved) {
        if (ctx->err_out) {
            ctx->err_out->error_offset = (size_t)(fields[1] - cur_buf);
            ctx->err_out->token_length = strlen(fields[1]);
        }
        return -1;
    }

    if (ctx->visited_count >= ctx->visited_cap) {
        if (ctx->err_out) ctx->err_out->error_message = "Ancestor path stack exhausted";
        free(resolved);
        return -1;
    }

    dev_t cur_dev = 0;
    ino_t cur_ino = 0;
    errno = 0;
    char *file_content = ctx->load_file_cb ? ctx->load_file_cb(ctx, resolved, &cur_dev, &cur_ino) : NULL;
    if (!file_content) {
        if (ctx->err_out) {
            /* review Z-2: the readers refuse a file with a NUL byte (EILSEQ): the parser stops at the first NUL, and the rest was lost */
            ctx->err_out->error_message = errno == EILSEQ ? "$INCLUDE file contains a NUL byte" : "$INCLUDE file could not be read or fstat failed";
            ctx->err_out->error_offset = (size_t)(fields[1] - cur_buf);
            ctx->err_out->token_length = strlen(fields[1]);
        }
        free(resolved);
        return -1;
    }

    // --- 循環検出: 祖先スタックの中に同じinode(dev, ino)があれば拒否 ---
    for (int i = 0; i < ctx->visited_count; i++) {
        if (ctx->visited_devs && ctx->visited_inos && 
            ctx->visited_devs[i] == cur_dev && ctx->visited_inos[i] == cur_ino) {
            if (ctx->err_out) {
                ctx->err_out->error_message = "Circular $INCLUDE detected";
                ctx->err_out->error_offset = (size_t)(fields[1] - cur_buf);
                ctx->err_out->token_length = strlen(fields[1]);
            }
            free(file_content);
            free(resolved);
            return -1;
        }
    }

    char *display_copy = strdup(file_content);
    if (!display_copy) {
        free(file_content);
        if (ctx->err_out) ctx->err_out->error_message = "Out of memory";
        free(resolved);
        return -1;
    }

    if (zone_arena_add_file(arena, file_content, display_copy, resolved) != 0) {
        free(file_content);
        free(display_copy);
        free(resolved);
        if (ctx->err_out) ctx->err_out->error_message = "Out of memory";
        return -1;
    }

    /* RFC 1035 §5.1: $INCLUDE の origin 引数も、相対名なら現在の origin を補う (R-22 d) */
    char *child_origin = *st->origin_io;
    if (field_idx > 2) {
        child_origin = expand_domain_name(fields[2], *st->origin_io, arena);
        if (!child_origin) {
            if (ctx->err_out) ctx->err_out->error_message = "Out of memory";
            return -1;
        }
        if (!validate_domain_name_length(child_origin, ctx->err_out, fields[2], cur_buf))
            return -1;
    }

    ctx->visited_paths[ctx->visited_count] = resolved;
    if (ctx->visited_devs) ctx->visited_devs[ctx->visited_count] = cur_dev;
    if (ctx->visited_inos) ctx->visited_inos[ctx->visited_count] = cur_ino;
    ctx->visited_count++;

    parse_context_t child_ctx = *ctx;
    child_ctx.default_origin = child_origin;
    child_ctx.current_depth = ctx->current_depth + 1;
    child_ctx.cur_file = resolved;
    zone_parse_state_t child_st = *st;
    child_st.origin_io = &child_origin;

    int rc = parse_zone_buffer(file_content, strlen(file_content), arena, &child_ctx, &child_st, false);
    ctx->no_ttl_count = child_ctx.no_ttl_count;               /* the child worked on a copy */
    ctx->first_no_ttl_owner = child_ctx.first_no_ttl_owner;
    ctx->first_no_ttl_file = child_ctx.first_no_ttl_file;
    ctx->first_no_ttl_line = child_ctx.first_no_ttl_line;
    ctx->long_txt_count = child_ctx.long_txt_count;
    ctx->first_long_txt_owner = child_ctx.first_long_txt_owner;
    ctx->first_long_txt_file = child_ctx.first_long_txt_file;
    ctx->first_long_txt_line = child_ctx.first_long_txt_line;
    ctx->generated_count = child_ctx.generated_count;

    if (rc < 0 && ctx && ctx->err_out && !ctx->err_out->file_path) {
        ctx->err_out->file_path = resolved;
    }

    ctx->visited_count--;

    return rc;
}

/* The most records the text may make while it is read: a backstop for memory, not the limit.  The exact max-records is zone_arena_check_limits(),
 * after the records that are left out (out of the zone, not encodable) are gone, as BIND counts; a zone of 4 records and one out of the zone
 * loads with max-records 4.  The limit and as many again (at most 64 Ki more) leave room for such records, and a text far over is stopped here. */
static size_t parse_records_backstop(const parse_context_t *ctx) {
    if (!ctx || !ctx->max_records) return 0;
    size_t extra = ctx->max_records < 65536 ? ctx->max_records : 65536;
    return ctx->max_records > SIZE_MAX / 2 ? SIZE_MAX : ctx->max_records + extra;
}

/* A parenthesis of the expanded $GENERATE rhs: BIND reads it as text again, where an unbalanced one (outside quotes, not escaped) is an error and a
 * balanced pair is a group, "(x)", "a\(b" and a quoted "(" are all fine. */
static bool generate_rhs_parens_balanced(const char *s) {
    int depth = 0;
    bool q = false;
    for (; *s; s++) {
        if (*s == '\\' && s[1]) { s++; continue; }
        if (*s == '"') { q = !q; continue; }
        if (q) continue;
        if (*s == '(') depth++;
        else if (*s == ')' && --depth < 0) return false;
    }
    return depth == 0;
}

dns_record_t *arena_alloc_record(zone_arena_t *arena, parse_context_t *ctx, const char *err_pos, const char *buf) {
    /* the backstop of memory holds while the text is read, for every record (a line, $GENERATE, $INCLUDE) */
    if (ctx && ctx->max_records && arena->count >= parse_records_backstop(ctx)) {
        if (ctx->err_out) {
            snprintf(ctx->err_out->detail, sizeof(ctx->err_out->detail), "too many records while reading (parse limit %zu, max-records %zu)", parse_records_backstop(ctx), ctx->max_records);
            ctx->err_out->error_message = ctx->err_out->detail;
            ctx->err_out->error_offset = (size_t)(err_pos - buf);
            ctx->err_out->token_length = 1;
        }
        return NULL;
    }
    if (arena->count >= arena->records_cap) {
        size_t new_cap = arena->records_cap == 0 ? 16 : arena->records_cap * 2;
        dns_record_t *new_records = dns_records_grow(arena->records, arena->records_cap, new_cap);
        if (!new_records) {
            if (ctx && ctx->err_out) {
                ctx->err_out->error_message = "Out of memory";
                ctx->err_out->error_offset = (size_t)(err_pos - buf);
                ctx->err_out->token_length = 1;
            }
            return NULL;
        }
        arena->records = new_records;
        arena->records_cap = new_cap;
    }
    dns_record_t *rec = &arena->records[arena->count++];
    memset(rec, 0, sizeof(dns_record_t));
    rec->line = arena->read_line <= UINT32_MAX ? (uint32_t)arena->read_line : 0;
    rec->file_no = arena->read_file;
    return rec;
}

bool arena_record_alloc_rdata(zone_arena_t *arena, dns_record_t *rec, int n) {
  rec->rdata = n > 0 ? arena_alloc(arena, (size_t)n * sizeof(char *)) : NULL;
  if (rec->rdata) memset(rec->rdata, 0, (size_t)n * sizeof(char *));   /* 書かなかった要素は NULL (従来の配列と同じ) */
  return n <= 0 || rec->rdata != NULL;
}

/* クラス欄のニーモニック (RFC 1035 §5.1, RFC 3597 §5)。大文字小文字は区別しない (RFC 1035 §2.3.3)。
 * NONE/ANY も「クラス欄」としては認識し、ゾーンデータに使えるかは呼び出し側で判定する。 */
static bool parse_class_token(const char *s, uint16_t *out) {
    if (strcasecmp(s, "IN") == 0) { *out = 1; return true; }
    if (strcasecmp(s, "CH") == 0) { *out = 3; return true; }
    if (strcasecmp(s, "HS") == 0) { *out = 4; return true; }
    if (strcasecmp(s, "NONE") == 0) { *out = 254; return true; }
    if (strcasecmp(s, "ANY") == 0) { *out = 255; return true; }
    if (strncasecmp(s, "CLASS", 5) == 0 && s[5] != '\0') {
        unsigned long v = 0;
        for (const char *d = s + 5; *d; d++) {
            if (*d < '0' || *d > '9') return false;
            v = v * 10 + (unsigned long)(*d - '0');
            if (v > 65535) return false;
        }
        *out = (uint16_t)v;
        return true;
    }
    return false;
}

/* ゾーンデータとして置けないクラス: 0 (予約)、NONE/ANY (QCLASS と UPDATE 専用。RFC 6895 §3.2、
 * RFC 2136 §2.4)、KariDNS が内部で使う私用クラス (ゾーンファイルから注入させない)。 */
static bool class_allowed_in_zone_data(uint16_t cls) {
    return cls != 0 && cls != 254 && cls != 255 && cls != DNS_CLASS_KARIDNS_EXT;
}

static void upcase_in_place(char *s) {
    for (; *s; s++) *s = (char)toupper((unsigned char)*s);
}

/* The class of a record as BIND 9.20 prints it in "class '%s' != zone class '%s'" (lib/dns/master.c load_text(), DNS_R_BADCLASS). */
static void zone_class_name(uint16_t cls, char out[16]) {
    if (cls == 1) strcpy(out, "IN");
    else if (cls == 3) strcpy(out, "CH");
    else if (cls == 4) strcpy(out, "HS");
    else snprintf(out, 16, "CLASS%u", (unsigned)cls);
}

/* TXT-like types: one or more <character-string>s (RFC 1035 section 3.3.14; SPF 99, NINFO 56, AVC 258, RESINFO 261, WALLET 262 have the same form) */
static bool zone_txt_like(uint16_t t) {
    return t == 16 || t == 99 || t == 56 || t == 258 || t == 261 || t == 262;
}

/* A record with a character-string over 255 octets (split below / by the encoder): counted so that karicheck can warn that BIND refuses it */
static void note_long_txt(parse_context_t *ctx, const char *owner) {
    if (!ctx) return;
    if (ctx->long_txt_count == 0) {
        ctx->first_long_txt_owner = owner;
        ctx->first_long_txt_file = ctx->cur_file;
        ctx->first_long_txt_line = ctx->cur_line;
    }
    ctx->long_txt_count++;
}

/* The character-strings s[0..n) (lengths len[]: a string may hold NUL octets, \000) of a TXT-like record as the RDATA octets (RFC 3597 s5
 * form, set as rec->generic_data): each string is cut into 255-octet <character-string>s, as serialize_dns_record() does for the text fields.
 * 0, or -1 with the error set (the whole RDATA must fit a 16-bit RDLENGTH). */
static int zone_txt_blob(parse_context_t *ctx, zone_arena_t *arena, dns_record_t *rec, const char *buf,
                         char *const *s, const size_t *len, int n) {
    uint8_t *blob = (uint8_t *)malloc(65535);
    size_t glen = 0;
    bool long_noted = false;
    if (!blob) {
        zone_generic_rdata_error(ctx, rec->type, buf, "Out of memory");
        return -1;
    }
    for (int j = 0; j < n; j++) {
        size_t left = len[j];
        const char *p = s[j];
        if (left > 255 && !long_noted) {
            note_long_txt(ctx, rec->name);
            long_noted = true;
        }
        do {
            size_t piece = left > 255 ? 255 : left;
            if (glen + 1 + piece > 65535) {
                free(blob);
                zone_generic_rdata_error(ctx, rec->type, buf, "TXT RDATA longer than 65535 octets");
                return -1;
            }
            blob[glen++] = (uint8_t)piece;
            memcpy(blob + glen, p, piece);
            glen += piece;
            p += piece;
            left -= piece;
        } while (left > 0);
    }
    uint8_t *keep = (uint8_t *)arena_alloc(arena, glen);
    if (!keep) {
        free(blob);
        zone_generic_rdata_error(ctx, rec->type, buf, "Out of memory");
        return -1;
    }
    memcpy(keep, blob, glen);
    free(blob);
    rec->generic_data = keep;
    rec->generic_len = (uint16_t)glen;
    rec->rdata_count = 0;
    return 0;
}

typedef struct { uint64_t start, stop, step; } generate_range_t;

static int parse_generate_range(const char *range_str, generate_range_t *out, parse_error_t *err_out) {
    char *dash = strchr(range_str, '-');
    if (!dash) {
        if (err_out) err_out->error_message = "$GENERATE range must be start-stop[/step]";
        return -1;
    }
    char *endptr;
    uint64_t start = strtoull(range_str, &endptr, 10);
    if (endptr != dash || endptr == range_str) {
        if (err_out) err_out->error_message = "$GENERATE invalid start value";
        return -1;
    }
    const char *stop_str = dash + 1;
    uint64_t stop = strtoull(stop_str, &endptr, 10);
    if (endptr == stop_str) {
        if (err_out) err_out->error_message = "$GENERATE invalid stop value";
        return -1;
    }
    uint64_t step = 1;
    if (*endptr == '/') {
        const char *step_str = endptr + 1;
        step = strtoull(step_str, &endptr, 10);
        if (endptr == step_str) {
            if (err_out) err_out->error_message = "$GENERATE invalid step value";
            return -1;
        }
    }
    if (*endptr != '\0') {
        if (err_out) err_out->error_message = "$GENERATE invalid range syntax";
        return -1;
    }

    if (stop < start) {
        if (err_out) err_out->error_message = "$GENERATE range: stop must be >= start";
        return -1;
    }
    if (step == 0) {
        if (err_out) err_out->error_message = "$GENERATE step must not be 0";
        return -1;
    }
    if (start > 0xFFFFFFFFULL || stop > 0xFFFFFFFFULL) {
        if (err_out) err_out->error_message = "$GENERATE range: values must fit in 32-bit";
        return -1;
    }

    uint64_t count = (stop - start) / step + 1;
    if (count > ZONE_GENERATE_PER_DIRECTIVE_MAX) {
        if (err_out) err_out->error_message = "$GENERATE range exceeds maximum record count (100000 per statement)";
        return -1;
    }

    out->start = start; out->stop = stop; out->step = step;
    return 0;
}

/* BIND の $GENERATE の n/N 修飾子 (lib/dns/master.c nibbles()): 値を下位ニブルから順に 1 桁ずつ
 * '.' で区切って書く (逆引きの ip6.arpa 名を作るため)。width は '.' も含めた文字数で、足りなければ 0 を補う。 */
static int generate_nibbles(char *out, size_t out_cap, int width, char mode, uint64_t value) {
    static const char hex_lc[] = "0123456789abcdef", hex_uc[] = "0123456789ABCDEF";
    const char *hex = (mode == 'n') ? hex_lc : hex_uc;
    size_t n = 0;
    do {
        if (n + 1 >= out_cap) return -1;
        out[n++] = hex[value & 0x0f];
        value >>= 4;
        if (width > 0) width--;
        if (width > 0 || value != 0) {
            if (n + 1 >= out_cap) return -1;
            out[n++] = '.';
            if (width > 0) width--;
        }
    } while (value != 0 || width > 0);
    out[n] = '\0';
    return (int)n;
}

/* BIND の genname() と同じ規則で $GENERATE の lhs / rhs を展開する。
 * "$" は値、"$$" は "$"、"${offset[,width[,base]]}" の base は d o x X n N。
 * '\' はその次の 1 文字と一緒にそのまま写す ("\$" は後で名前・RDATA として読むときに '$' になる)。 */
static size_t expand_generate_template(const char *tmpl, uint64_t value, char *out, size_t out_cap, parse_error_t *err_out) {
    size_t out_len = 0;
    for (const char *p = tmpl; *p; ) {
        if (*p == '\\') {
            size_t n = (p[1] != '\0') ? 2 : 1;
            if (out_len + n > out_cap) return (size_t)-1;
            memcpy(out + out_len, p, n);
            out_len += n;
            p += n;
            continue;
        }
        if (*p == '$') {
            p++;
            if (*p == '$') {
                if (out_len + 1 > out_cap) return (size_t)-1;
                out[out_len++] = '$';
                p++;
                continue;
            }
            int64_t offset = 0;
            int width = 0;
            char base = 'd';
            if (*p == '{') {
                char *end;
                errno = 0;
                long long ov = strtoll(p + 1, &end, 10);
                p = end;
                /* BIND は offset を int で持つ。範囲外は黙って丸めず拒否する (value + offset の符号付き
                 * オーバーフロー = UB も、これで起きない: value は 32 bit に収まる) */
                if (errno == ERANGE || ov < INT32_MIN || ov > INT32_MAX) {
                    if (err_out) err_out->error_message = "$GENERATE offset out of range (32-bit signed)";
                    return (size_t)-1;
                }
                offset = ov;
                if (*p == ',') {
                    errno = 0;
                    long wv = strtol(p + 1, &end, 10);
                    p = end;
                    if (errno == ERANGE || wv < 0 || wv > 64) {
                        if (err_out) err_out->error_message = "$GENERATE width out of range (0-64)";
                        return (size_t)-1;
                    }
                    width = (int)wv;
                    if (*p == ',') {
                        p++;
                        if (*p == '\0') {
                            if (err_out) err_out->error_message = "$GENERATE malformed ${...} substitution";
                            return (size_t)-1;
                        }
                        base = *p++;
                    }
                }
                if (*p != '}') {
                    if (err_out) err_out->error_message = "$GENERATE malformed ${...} substitution";
                    return (size_t)-1;
                }
                p++;
            }
            if (base != 'd' && base != 'o' && base != 'x' && base != 'X' && base != 'n' && base != 'N') {
                if (err_out) err_out->error_message = "$GENERATE base must be one of d,o,x,X,n,N";
                return (size_t)-1;
            }

            int64_t v = (int64_t)value + offset;
            char numbuf[160];
            int n;
            if (base == 'n' || base == 'N') {
                if (v < 0) {
                    if (err_out) err_out->error_message = "$GENERATE nibble value must not be negative";
                    return (size_t)-1;
                }
                n = generate_nibbles(numbuf, sizeof(numbuf), width, base, (uint64_t)v);
            } else {
                const char *fmt = (base == 'd') ? "%0*lld" : (base == 'o') ? "%0*llo" : (base == 'x') ? "%0*llx" : "%0*llX";
                n = (base == 'd') ? snprintf(numbuf, sizeof(numbuf), fmt, width, (long long)v)
                                  : snprintf(numbuf, sizeof(numbuf), fmt, width, (unsigned long long)v);
            }
            if (n < 0 || (size_t)n >= sizeof(numbuf)) return (size_t)-1;
            if (out_len + (size_t)n > out_cap) return (size_t)-1;
            memcpy(out + out_len, numbuf, (size_t)n);
            out_len += (size_t)n;
        } else {
            if (out_len + 1 > out_cap) return (size_t)-1;
            out[out_len++] = *p++;
        }
    }
    if (out_len + 1 > out_cap) return (size_t)-1;
    out[out_len] = '\0';
    return out_len;
}

static void generate_error(parse_context_t *ctx, const char *msg, const char *tok, const char *cur_buf) {
    if (!ctx || !ctx->err_out) return;
    if (msg) ctx->err_out->error_message = msg;
    ctx->err_out->error_offset = (size_t)(tok - cur_buf);
    ctx->err_out->token_length = strlen(tok);
}

/* 展開した lhs は 1 行の先頭のオーナー名として読み直すので、1 トークンでなければならない */
static bool generate_lhs_is_single_token(const char *s) {
    if (s[0] == '\0' || s[0] == '$') return false;
    for (; *s; s++) {
        if (*s == '\\') {
            if (s[1] == '\0') return false;
            s++;
            continue;
        }
        if (IS_SPACE(*s) || IS_NEWLINE(*s) || *s == '"' || *s == ';' || *s == '(' || *s == ')') return false;
    }
    return true;
}

/* $GENERATE range lhs [ttl] [class] type rhs (BIND の構文。ttl と class は順不同)。
 * rhs は 1 フィールドで、空白を含む RDATA は引用符で囲む (例: MX "10 mail$")。
 * 値ごとに "lhs [ttl] [class] type rhs" の 1 行を作り、通常のレコード行と同じ処理に通す
 * (BIND も展開した rhs を通常の RDATA として読む)。そのため型の制限は無く、検証・エスケープ・
 * TTL の既定値・$ECS-SUBNET / $LOCATION のタグも通常の行と同じになる (R-22 e, D-18)。 */
static int process_generate(char **fields, int field_idx, zone_arena_t *arena,
                             parse_context_t *ctx, const zone_parse_state_t *st, const char *cur_buf) {
    if (field_idx < 5) {
        generate_error(ctx, "$GENERATE requires range lhs [ttl] [class] type rhs", fields[0], cur_buf);
        return -1;
    }
    parse_error_t local_err = {0};
    generate_range_t range;
    if (parse_generate_range(fields[1], &range, &local_err) != 0) {
        generate_error(ctx, local_err.error_message, fields[1], cur_buf);
        return -1;
    }

    const char *lhs_tmpl = fields[2];
    const char *ttl_str = NULL, *class_str = NULL, *type_str = NULL, *rhs_tmpl = NULL;
    int i = 3;
    for (; i < field_idx; i++) {
        uint16_t cls;
        if (!ttl_str && fields[i][0] >= '0' && fields[i][0] <= '9') {
            ttl_str = fields[i];
        } else if (!class_str && parse_class_token(fields[i], &cls)) {
            class_str = fields[i];
        } else {
            type_str = fields[i];
            break;
        }
    }
    if (type_str && i + 1 < field_idx) rhs_tmpl = fields[i + 1];
    if (!type_str || !rhs_tmpl) {
        generate_error(ctx, "$GENERATE requires range lhs [ttl] [class] type rhs", fields[0], cur_buf);
        return -1;
    }
    if (i + 2 < field_idx) {
        generate_error(ctx, "$GENERATE rhs must be a single field (quote an rhs that contains spaces)",
                       fields[i + 2], cur_buf);
        return -1;
    }
    if (get_type_code(type_str) == 0 && strcasecmp(type_str, "ALIAS") != 0 && strcasecmp(type_str, "LUA") != 0) {
        generate_error(ctx, "Unknown record type", type_str, cur_buf);
        return -1;
    }

    /* review Z-1: the bound per statement left the zone unbounded (10,000 statements of 100,000 records fit in 350 KB).  The total of the
     * zone and max-records are checked before the statement makes a record, so a zone over them fails at once, not after it ate the memory. */
    uint64_t count = (range.stop - range.start) / range.step + 1;
    if (ctx) {
        if (ctx->generated_count + count > ZONE_GENERATE_TOTAL_MAX) {
            generate_error(ctx, "$GENERATE: the zone asks for more than 1000000 generated records in all", fields[1], cur_buf);
            return -1;
        }
        if (ctx->max_records && arena->count + count > parse_records_backstop(ctx)) {
            if (ctx->err_out)
                snprintf(ctx->err_out->detail, sizeof(ctx->err_out->detail), "$GENERATE: %llu more records are over the parse limit of %zu records (max-records %zu)",
                         (unsigned long long)count, parse_records_backstop(ctx), ctx->max_records);
            generate_error(ctx, ctx->err_out ? ctx->err_out->detail : NULL, fields[1], cur_buf);
            return -1;
        }
        ctx->generated_count += (size_t)count;
    }

    char lhs_buf[DNS_NAME_TEXT_SIZE], rhs_buf[4096];
    for (uint64_t v = range.start; v <= range.stop; v += range.step) {
        size_t lhs_len = expand_generate_template(lhs_tmpl, v, lhs_buf, sizeof(lhs_buf), &local_err);
        if (lhs_len == (size_t)-1) {
            generate_error(ctx, local_err.error_message ? local_err.error_message : "$GENERATE lhs expansion failed",
                           fields[2], cur_buf);
            return -1;
        }
        if (lhs_buf[0] == '$') {   /* an owner "$ORIGIN" is a name, as in BIND (\$ORIGIN.zone.), not a directive */
            if (lhs_len + 2 >= sizeof(lhs_buf)) {
                generate_error(ctx, "$GENERATE lhs is too long", fields[2], cur_buf);
                return -1;
            }
            memmove(lhs_buf + 1, lhs_buf, lhs_len + 1);
            lhs_buf[0] = '\\';
            lhs_len++;
        }
        if (!generate_lhs_is_single_token(lhs_buf)) {
            generate_error(ctx, "$GENERATE lhs must expand to a single owner name", fields[2], cur_buf);
            return -1;
        }
        size_t rhs_len = expand_generate_template(rhs_tmpl, v, rhs_buf, sizeof(rhs_buf), &local_err);
        if (rhs_len == (size_t)-1) {
            generate_error(ctx, local_err.error_message ? local_err.error_message : "$GENERATE rhs expansion failed",
                           rhs_tmpl, cur_buf);
            return -1;
        }
        if (!generate_rhs_parens_balanced(rhs_buf)) {   /* BIND reads the expanded rhs as text again: an unbalanced parenthesis is an error there */
            generate_error(ctx, "unbalanced parentheses (in the rhs of $GENERATE)", rhs_tmpl, cur_buf);
            return -1;
        }
        /* One value makes one line, so one record.  A "\<LF>" inside the quoted rhs gets here as a line break and the text after it
         * would be read as more lines, records and directives that the caps above never counted.  BIND reads one record from the rhs. */
        if (memchr(rhs_buf, '\n', rhs_len) || memchr(rhs_buf, '\r', rhs_len)) {
            generate_error(ctx, "$GENERATE rhs must not contain a line break", rhs_tmpl, cur_buf);
            return -1;
        }

        /* レコードは行バッファ内の文字列を指すので、行はアリーナに置く */
        size_t line_cap = lhs_len + rhs_len + strlen(type_str) + (ttl_str ? strlen(ttl_str) : 0) +
                          (class_str ? strlen(class_str) : 0) + 8;
        char *line = arena_alloc(arena, line_cap);
        if (!line) {
            generate_error(ctx, "Out of memory", fields[0], cur_buf);
            return -1;
        }
        int line_len = snprintf(line, line_cap, "%s %s%s%s%s%s %s\n", lhs_buf,
                                ttl_str ? ttl_str : "", ttl_str ? " " : "",
                                class_str ? class_str : "", class_str ? " " : "", type_str, rhs_buf);
        if (line_len < 0 || (size_t)line_len >= line_cap) {
            generate_error(ctx, "$GENERATE line too long", fields[0], cur_buf);
            return -1;
        }

        /* 生成した行で origin が変わることは無いが、親の origin は書き換えさせない */
        char *gen_origin = *st->origin_io;
        zone_parse_state_t gen_st = *st;
        gen_st.origin_io = &gen_origin;
        bool was_gen = ctx && ctx->in_generate;
        if (ctx) ctx->in_generate = true;           /* the generated records are on the line of the $GENERATE statement */
        size_t before = arena->count;
        int grc = parse_zone_buffer(line, (size_t)line_len, arena, ctx, &gen_st, false);
        if (ctx) ctx->in_generate = was_gen;
        if (grc < 0) {
            /* エラー位置は生成した行ではなく、$GENERATE の行を指す */
            generate_error(ctx, NULL, fields[0], cur_buf);
            return -1;
        }
        /* the count the caps were checked with is one record per value: hold the loop to it */
        if (arena->count - before > 1 || (ctx && ctx->max_records && arena->count > parse_records_backstop(ctx))) {
            generate_error(ctx, "$GENERATE made more records than its range", fields[0], cur_buf);
            return -1;
        }

        if (range.stop - v < range.step) break;
    }
    return 0;
}

bool zone_text_has_nul(const char *buf, size_t size, parse_context_t *ctx) {
  const char *nul = buf && size ? memchr(buf, '\0', size) : NULL;
  if (!nul) return false;
  if (ctx && ctx->err_out) {
    ctx->err_out->error_message = "the zone file contains a NUL byte (the text after it would be lost)";
    ctx->err_out->error_offset = (size_t)(nul - buf);
    ctx->err_out->token_length = 1;
  }
  return true;
}

int parse_zone_fast(char *buf, size_t size, zone_arena_t *arena, parse_context_t *ctx) {
  if (zone_text_has_nul(buf, size, ctx)) return -1;   /* review Z-2 */
  char *origin = ctx ? (char *)ctx->default_origin : NULL;
  char *local_ttl_storage = NULL;
  char *last_ttl = NULL;
  char *local_ecs_tag_storage = NULL;
  char *local_loc_tag_storage = NULL;
  zone_parse_state_t st = {
    .origin_io = &origin,
    .ttl_io = (ctx && ctx->shared_ttl_io) ? ctx->shared_ttl_io : &local_ttl_storage,
    .last_ttl_io = &last_ttl,
    .ecs_tag_io = (ctx && ctx->shared_ecs_tag_io) ? ctx->shared_ecs_tag_io : &local_ecs_tag_storage,
    .loc_tag_io = (ctx && ctx->shared_loc_tag_io) ? ctx->shared_loc_tag_io : &local_loc_tag_storage,
  };
  return parse_zone_buffer(buf, size, arena, ctx, &st, true);
}

/* RDATA の最後のフィールドが空白で分割できる base64 / 16 進の値である型について、その前にあるフィールド数を返す
 * (それ以外の型は -1)。 */
static int trailing_blob_lead_fields(uint16_t type_code) {
  switch (type_code) {
  case 24: case 46:                 // SIG, RRSIG: 署名 (base64)
    return 8;
  case 25: case 48: case 60:        // KEY, DNSKEY, CDNSKEY: 公開鍵 (base64)
  case 43: case 59:                 // DS, CDS: ダイジェスト (16 進)
  case 32768: case 32769:           // TA, DLV: ダイジェスト (16 進)
  case 37:                          // CERT: 証明書 (base64)
  case 52: case 53:                 // TLSA, SMIMEA: 関連データ (16 進)
    return 3;
  case 49: case 61:                 // DHCID, OPENPGPKEY: RDATA 全体が base64
  case 31: case 32:                 // EID, NIMLOC: RDATA 全体が 16 進 (BIND eid_31.c / nimloc_32.c は 1 個以上のトークンを連結する)
    return 0;
  default:
    return -1;
  }
}

/* fields[from] .. fields[count - 1] を fields[from] に詰めて連結し、新しいフィールド数 (from + 1) を返す。
 * 各フィールドはバッファ内で後ろほど大きなアドレスにある NUL 終端の文字列なので、その場で前へ詰められる。 */
static int join_trailing_fields(char **fields, int from, int count) {
  char *dst = fields[from] + strlen(fields[from]);
  for (int j = from + 1; j < count; j++) {
    size_t len = strlen(fields[j]);
    memmove(dst, fields[j], len);
    dst += len;
  }
  *dst = '\0';
  return from + 1;
}

/* Is field j of the RDATA of a record of this type a domain name (by position, as the text forms put the names)?  One table for the pass that
 * unescapes the fields (a name keeps its escapes) and for the name length check; the expansion of relative names below follows the same
 * positions.  review low L4 dns_zone_parser.c [6]: IPSECKEY / AMTRELAY gateway (RFC 4025 s2.1, RFC 8777 s4.2.3), SVCB / HTTPS TargetName
 * (RFC 9460 s2.2) and the HIP Rendezvous Servers (RFC 8005 s5) were unescaped first, so "a\.b" became the two labels a and b. */
static bool zone_rdata_name_field(uint16_t type, int j) {
  switch (type) {
    case 2: case 3: case 4: case 5: case 7: case 8: case 9: case 12: case 23: case 39:   /* NS MD MF CNAME MB MG MR PTR NSAP-PTR DNAME */
    case 30:                                                                              /* NXT (RFC 2535): Next Domain Name */
    case 47:                                                                              /* NSEC: Next Domain Name (RFC 4034 s4.2) */
      return j == 0;
    case 24: case 46: return j == 7;                                                      /* SIG, RRSIG: Signer's Name (RFC 2535 s7.2, RFC 4034 s3.2) */
    case 66: return j == 3;                                                               /* DSYNC: Target (RFC 9859 s2.2) */
    case 15: case 18: case 21: case 36: case 107:                                         /* MX AFSDB RT KX LP */
    case 64: case 65:                                                                     /* SVCB HTTPS: TargetName */
      return j == 1;
    case 6: case 14: case 17: case 58:                                                    /* SOA MINFO RP TALINK */
      return j == 0 || j == 1;
    case 26: return j == 1 || j == 2;                                                     /* PX */
    case 33: case 45: case 260: return j == 3;                                            /* SRV; IPSECKEY, AMTRELAY gateway */
    case 35: return j == 5;                                                               /* NAPTR */
    case 38: return j == 1 || j == 2;                                                     /* A6 (RFC 2874): prefix name (after the address suffix, which is not there for a prefix of 128; the suffix has no escapes) */
    case 55: return j >= 3;                                                               /* HIP: Rendezvous Servers */
    default: return false;
  }
}

/* The number of RDATA fields of a type whose text form has a fixed number of them (each one token), or 0: the encoder reads the fields it
 * needs and ignored the rest, so "x CNAME a b c" loaded as "x CNAME a" and "x MX 10 a b" as "x MX 10 a"; BIND refuses them ("extra input
 * text", lib/dns/rdata.c dns_rdata_fromtext()).  Not here: the types whose last field is a list or a value that may be split into tokens
 * (TXT and the other character-string lists, WKS, APL, LOC, the base64 / hex blobs, the type bit maps, HIP, IPSECKEY, SVCB, ...), and those
 * the parser checks with a message of their own (A, AAAA, HINFO, X25, ISDN, GPOS, NSAP, A6).  The counts are those of the text forms of the
 * RFCs (the section of each) and of BIND's fromtext functions, which read exactly that many tokens. */
static int zone_rdata_fixed_fields(uint16_t type) {
  switch (type) {
    case 2: case 3: case 4: case 5: case 7: case 8: case 9: case 12:   /* NS MD MF CNAME MB MG MR PTR: one <domain-name> (RFC 1035 3.3) */
    case 23:                                                            /* NSAP-PTR (RFC 1348): one name */
    case 39:                                                            /* DNAME (RFC 6672 section 2.5): one name */
    case 34:                                                            /* ATMA: one address token (BIND atma_34.c) */
    case 108: case 109:                                                 /* EUI48, EUI64 (RFC 7043): one token */
      return 1;
    case 15:                                                            /* MX: preference exchange (RFC 1035 3.3.9) */
    case 14: case 17:                                                   /* MINFO (RFC 1035 3.3.7), RP (RFC 1183): two names */
    case 18: case 21: case 36:                                          /* AFSDB, RT (RFC 1183), KX (RFC 2230): preference name */
    case 107:                                                           /* LP (RFC 6742): preference FQDN */
    case 58:                                                            /* TALINK: previous and next name */
    case 104: case 105: case 106:                                       /* NID, L32, L64 (RFC 6742): preference locator */
      return 2;
    case 26:                                                            /* PX (RFC 2163): preference MAP822 MAPX400 */
    case 256:                                                           /* URI (RFC 7553): priority weight target */
    case 257:                                                           /* CAA (RFC 8659 section 4.1.1): flags tag value */
      return 3;
    case 33:                                                            /* SRV (RFC 2782): priority weight port target */
    case 51:                                                            /* NSEC3PARAM (RFC 5155 section 4.3): algorithm flags iterations salt */
    case 66:                                                            /* DSYNC (RFC 9859 section 2.2): RRtype scheme port target */
    case 260:                                                           /* AMTRELAY (RFC 8777): precedence D type relay */
      return 4;
    case 35:                                                            /* NAPTR (RFC 3403): order pref flags services regexp replacement */
      return 6;
    case 6:                                                             /* SOA (RFC 1035 3.3.13): two names and five numbers */
      return 7;
    default:
      return 0;
  }
}

/* May field j of the type be a quoted string?  Only a <character-string> (RFC 1035 5.1, 3.3): TXT and its kin, HINFO, X25, ISDN, GPOS,
 * the NAPTR flags / services / regexp (RFC 3403), the URI target (RFC 7553), the CAA value (RFC 8659 4.1.1), the DOA media type;
 * the SVCB / HTTPS TargetName (BIND takes it quoted).  A SvcParam is quoted only as key="value" (RFC 9460 2.1, Appendix A; BIND's qvpair
 * token): BIND refuses "alpn=h2" in quotes (unexpected token) and a quoted SvcPriority (not a valid number).  Elsewhere BIND refuses a
 * quoted token. */
static bool zone_rdata_quoted_ok(uint16_t type, int j) {
  switch (type) {
    case 16: case 99: case 56: case 258: case 261: case 262:   /* TXT SPF NINFO AVC RESINFO WALLET */
    case 13: case 19: case 20:                                 /* HINFO X25 ISDN */
    case 27:                                                   /* GPOS: three <character-string>s (RFC 1712 section 3) */
      return true;
    case 64: case 65: return j == 1;                           /* SVCB HTTPS: the TargetName */
    case 35: return j >= 2 && j <= 4;                          /* NAPTR */
    case 256: case 257: return j == 2;                         /* URI, CAA */
    case 259: return j == 3;                                   /* DOA */
    default: return false;
  }
}

/* the labels of a name in the canonical text form, the root not counted ("a.b." 2, "a\.b." 1, "." 0) */
static int dns_name_label_count(const char *name) {
  size_t n = dns_name_len_no_root(name, strlen(name));
  if (n == 0) return 0;
  int labels = 1;
  for (size_t i = 0; i < n; i++)
    if (name[i] == '.' && !dns_char_is_escaped(name, i)) labels++;
  return labels;
}

/* finalize: 最上位のファイルの読み込みの最後に、全レコードの前処理キャッシュを作る。
 * $INCLUDE と $GENERATE の行は最上位がまとめて処理するので false で呼ぶ。 */
/* Text RDATA that encodes to a valid-looking wire form but is not what its type's text form allows: the encoder takes it (a type name it does not know is skipped, a
 * prefix name that is missing becomes the root) and the record would be served with other data than the zone file says.  zone_text_rdata_invalid() returns the karicheck
 * code of the rule that is broken and sets *why, or 0. */
static bool zone_text_decimal(const char *s, bool sign) {
  if (!s) return false;
  const char *p = s;
  if (sign && (*p == '+' || *p == '-')) p++;
  size_t digits = 0;
  while (*p >= '0' && *p <= '9') { p++; digits++; }
  if (sign && *p == '.') {
    p++;
    while (*p >= '0' && *p <= '9') { p++; digits++; }
  }
  return digits > 0 && *p == 0;
}
static bool zone_text_type_names(char *const *names, int n) {
  for (int i = 0; i < n; i++) {
    if (!names[i]) return false;
    if (get_type_code(names[i]) != 0) continue;
    /* a mnemonic or TYPEnnn; TYPE0 is taken as BIND takes it (RFC 4034 does not forbid it in a bit map; the encoder leaves it out) */
    if (strncasecmp(names[i], "TYPE", 4) != 0 || names[i][4] == '\0') return false;
    for (const char *p = names[i] + 4; *p; p++)
      if (*p != '0') return false;
  }
  return true;
}
static int zone_text_rdata_invalid(const dns_record_t *rec, const char **why) {
  switch (rec->type_code) {
    case 19:   /* X25: one <character-string>, the PSDN address, a string of decimal digits (RFC 1183 section 3.1); at least 4 of them, as BIND (x25_19.c) requires (the RFC
                * says only that it begins with the 3 digit DNIC) */
      if (rec->rdata_count != 1 || !zone_text_decimal(rec->rdata[0], false) || strlen(rec->rdata[0]) < 4) {
        *why = "X25 needs one address of at least 4 decimal digits (RFC 1183 section 3.1)";
        return (int)DC_ZONE_X25_ADDRESS;
      }
      return 0;
    case 24:   /* SIG (RFC 2535 section 7.2), as BIND sig_24.c: an unknown type covered was written as type 0 */
    case 46:   /* RRSIG: the type covered is a mnemonic or TYPEnnn (RFC 4034 section 3.2, RFC 3597 section 5) */
      if (rec->rdata_count >= 1 && !zone_text_type_names(rec->rdata, 1)) {
        *why = "RRSIG / SIG type covered is not a type mnemonic or TYPEnnn (RFC 4034 section 3.2, RFC 3597 section 5)";
        return (int)DC_ZONE_RDATA_TYPE_NAME;
      }
      return 0;
    case 47:   /* NSEC: the next name, then the types of the bit maps (RFC 4034 section 4.2) */
      if (rec->rdata_count >= 2 && !zone_text_type_names(rec->rdata + 1, rec->rdata_count - 1)) {
        *why = "NSEC type bit map names a type that is not a type mnemonic or TYPEnnn (RFC 4034 section 4.2, RFC 3597 section 5)";
        return (int)DC_ZONE_RDATA_TYPE_NAME;
      }
      return 0;
    case 50:   /* NSEC3: five fields, then the types (RFC 5155 section 3.2) */
      if (rec->rdata_count >= 6 && !zone_text_type_names(rec->rdata + 5, rec->rdata_count - 5)) {
        *why = "NSEC3 type bit map names a type that is not a type mnemonic or TYPEnnn (RFC 5155 section 3.2, RFC 3597 section 5)";
        return (int)DC_ZONE_RDATA_TYPE_NAME;
      }
      return 0;
    case 62:   /* CSYNC: serial, flags, the types of the bit map (RFC 7477 section 2.1.1) */
      if (rec->rdata_count >= 3 && !zone_text_type_names(rec->rdata + 2, rec->rdata_count - 2)) {
        *why = "CSYNC type bit map names a type that is not a type mnemonic or TYPEnnn (RFC 7477 section 2.1.1, RFC 3597 section 5)";
        return (int)DC_ZONE_RDATA_TYPE_NAME;
      }
      return 0;
    case 38: { /* A6: prefix length, the address suffix unless the prefix is 128, the prefix name unless the prefix is 0 (RFC 2874 section 3.1.1; Historic, RFC 6563) */
      char *end = NULL;
      unsigned long pl = rec->rdata_count >= 1 ? strtoul(rec->rdata[0], &end, 10) : 0;
      if (rec->rdata_count >= 1 && end && *end == '\0' && pl <= 128) {
        const int want = 1 + (pl < 128 ? 1 : 0) + (pl > 0 ? 1 : 0);
        if (rec->rdata_count != want) {
          *why = "A6 needs the prefix length, then the address suffix (not for a prefix of 128) and the prefix name (not for a prefix of 0) (RFC 2874 section 3.1.1)";
          return (int)DC_ZONE_A6_FIELDS;
        }
      }
      return 0;
    }
    default:
      return 0;
  }
}

/* The fields of the DNSSEC and CERT types that may be written as mnemonics (KEY / DNSKEY / CDNSKEY flags, protocol and algorithm: RFC 2535
 * 7.1, RFC 4034 2.2; the algorithm of RRSIG / SIG: RFC 4034 3.2; the algorithm and digest type of DS / CDS / TA / DLV: RFC 4034 5.3; the
 * type and algorithm of CERT: RFC 4398 2.2), and the KEY flags also in hexadecimal, as BIND 9.20 reads them (dns_keyflags_from_text() and
 * its siblings), are kept as decimal numbers: the writers (zone text, PowerDNS content, which takes only numbers) write the number, and
 * the code that reads these fields reads numbers only.  A field that is neither is left as it is (the encoder refuses it).  false: no memory */
static bool zone_text_numeric_fields(dns_record_t *rec, zone_arena_t *arena) {
  int idx[3], n = 0;
  switch (rec->type_code) {
    case 25: case 48: case 60: idx[n++] = 0; idx[n++] = 1; idx[n++] = 2; break;
    case 43: case 59: case 32768: case 32769: idx[n++] = 1; idx[n++] = 2; break;
    case 24: case 46: idx[n++] = 1; break;
    case 37: idx[n++] = 0; idx[n++] = 2; break;
    default: return true;
  }
  for (int k = 0; k < n; k++) {
    const int j = idx[k];
    if (j >= rec->rdata_count || !rec->rdata[j]) continue;
    const char *s = rec->rdata[j];
    uint16_t v16 = 0;
    uint8_t v8 = 0;
    bool ok;
    if (j == 0) ok = rec->type_code == 37 ? dns_cert_type_from_text(s, &v16) : dns_keyflags_from_text(s, &v16);
    else if (j == 1 && (rec->type_code == 25 || rec->type_code == 48 || rec->type_code == 60)) ok = dns_secproto_from_text(s, &v8);
    else if (j == 2 && (rec->type_code == 43 || rec->type_code == 59 || rec->type_code == 32768 || rec->type_code == 32769)) ok = dns_dsdigest_from_text(s, &v8);
    else ok = dns_secalg_from_text(s, &v8);
    if (!ok) continue;
    char num[8];
    snprintf(num, sizeof(num), "%u", j == 0 ? (unsigned)v16 : (unsigned)v8);
    if (strcmp(num, s) == 0) continue;
    char *c = arena_strdup(arena, num);
    if (!c) return false;
    rec->rdata[j] = c;
  }
  return true;
}

/* The DelegInfos of DELEG / DELEGPARAM (dns_deleg.h) are kept as the RDATA octets from here on, like a record written as "\#": the names in them are never compressed (draft-ietf-deleg-13 3.4) and
 * no reader wants them as fields.  dns_deleg_to_text() gives the text again. */
static int zone_deleg_to_wire(dns_record_t *rec, const bool *quoted, const char *origin, zone_arena_t *arena, parse_context_t *ctx, size_t err_off, size_t err_len) {
  const char *why = NULL;
  for (int j = 0; j < rec->rdata_count; j++)
    if (quoted[j]) why = "a quoted string where a DelegInfo stands: only its value is quoted, key=\"value\" (RFC 9460 2.1)";
  uint8_t *tmp = why ? NULL : malloc(65535);
  size_t len = 0;
  if (!why && !tmp) why = "Out of memory";
  if (!why) why = dns_deleg_from_text((const char *const *)rec->rdata, rec->rdata_count, origin, tmp, 65535, &len);
  uint8_t *blob = (uint8_t *)"";
  if (!why && len > 0) {
    blob = (uint8_t *)arena_alloc(arena, len);
    if (blob) memcpy(blob, tmp, len);
    else why = "Out of memory";
  }
  free(tmp);
  if (why) {
    if (ctx && ctx->err_out) {
      ctx->err_out->error_message = why;
      ctx->err_out->error_offset = err_off;
      ctx->err_out->token_length = err_len;
      ctx->err_out->diag_code = (int)DC_ZONE_DELEG_RDATA;
    }
    return -1;
  }
  rec->generic_data = blob;
  rec->generic_len = (uint16_t)len;
  rec->rdata_count = 0;
  return 0;
}

/* A text record whose RDATA, written in wire form, breaks the structure of its type (dns_rdata_structure_check()): an error of its
 * line, with the karicheck code of the rule (parse_error_t.diag_code).  The buffer is taken only for a type that has rules. */
bool (*zone_unencodable_explainer)(const dns_record_t *rec, char *out, size_t cap);

static int zone_text_rdata_check(const dns_record_t *rec, parse_context_t *ctx, size_t err_off) {
  if (!rec) return 0;
  dns_rdata_fault_t kind = DNS_RDF_OK;
  const char *why = NULL;
  bool alias = false;
  if (rec->type_code == 50 && rec->name && !(ctx && ctx->no_nsec3_owner_check) && !dns_nsec3_owner_text_ok(rec->name)) {
    /* the owner of an NSEC3 is the hash of a name in base32hex (RFC 5155 3): BIND 9.20 refuses another one, written as text or as "\#" ("bad owner
     * name (check-names)", master.c: an error for check-names warn too; checkowner_nsec3()); not when read as dnssec-signzone reads it */
    why = "NSEC3 owner name does not start with a base32hex hash of at most 39 octets (RFC 5155 3; BIND: bad owner name)";
    if (ctx && ctx->err_out) {
      ctx->err_out->error_message = why;
      ctx->err_out->error_offset = err_off;
      ctx->err_out->token_length = rec->type ? strlen(rec->type) : 0;
      ctx->err_out->diag_code = (int)DC_ZONE_NSEC3_OWNER;
    }
    return -1;
  }
  if (rec->generic_data) {
    /* the octets of "\#" were checked where they came in; BIND's check-svcb takes them too (named-checkzone 9.20: SVCB \# 9 0000 00 0003 0002 0035
     * is refused) */
    if (rec->type_code != 64 || !rec->name || (ctx && ctx->no_check_svcb) || !(why = dns_svcb_bind_check(rec->name, rec->generic_data, rec->generic_len, &alias))) return 0;
  }
  int code = why ? (alias ? (int)DC_ZONE_SVCB_ALIAS_PARAMS : (int)DC_ZONE_SVCB_DNS_PARAMS) : zone_text_rdata_invalid(rec, &why);
  if (!code) {
    /* The RDATA must write in wire form, for every type: a text record that does not (MX without a name, a TXT without a string, a TLSA that is not hex, a number out of range, ...)
     * is an error of its line, as BIND refuses the zone, and the same RDATA is refused from "\#", a tinydns ':' line and the wire.  It was left out at publish with a warning,
     * which let the zone load without the record (zone_arena_drop_unencodable() stays as the guard of the paths that build records without this parser: tinydns data lines,
     * zone images, the records of an UPDATE). */
    uint8_t *sb = malloc(65535);
    if (!sb) return 0;   /* (the publish step checks it again) */
    const long n = dns_record_canonical_rdata(rec, sb, 65535);
    if (n < 0) {
      if (rec->type_code == 42) {
        /* APL (RFC 3123 section 5): the text form is "[!]afi:address/prefix" with afi 1 (IPv4, prefix 0-32) or 2 (IPv6, prefix 0-128).  No item is valid (section 4). */
        why = "APL item is not [!]family:address/prefix with family 1 (IPv4, prefix 0-32) or 2 (IPv6, prefix 0-128) (RFC 3123 section 5)";
        code = (int)DC_ZONE_APL_ITEM;
      } else {
        why = "RDATA does not fit the record type (cannot be encoded in wire format)";
        code = (int)DC_ZONE_RDATA_UNENCODABLE;
      }
    } else if (rec->name && dns_rdata_has_structure_rule(rec->type_code) && !dns_rdata_fixed_len(rec->type_code) && rec->type_code != 16) {
      kind = dns_rdata_structure_check(rec->type_code, sb, (size_t)n, &why);   /* (the hot types of big zones are written at their size: no check) */
      code = kind == DNS_RDF_DS_DIGEST ? (int)DC_ZONE_DS_DIGEST_LENGTH
           : kind == DNS_RDF_SSHFP_FP ? (int)DC_ZONE_SSHFP_FINGERPRINT_LENGTH
           : kind == DNS_RDF_CAA_TAG ? (int)DC_ZONE_CAA_TAG_SYNTAX
           : kind == DNS_RDF_ZONEMD_DIGEST ? (int)DC_ZONE_ZONEMD_DIGEST_LENGTH
           : kind == DNS_RDF_SVCB_PARAMS ? (int)DC_ZONE_SVCB_PARAMS
           : 0;
    }
    if (kind == DNS_RDF_OK && !code && rec->type_code == 64 && rec->name && !(ctx && ctx->no_check_svcb) && (why = dns_svcb_bind_check(rec->name, sb, (size_t)n, &alias)) != NULL)
      code = alias ? (int)DC_ZONE_SVCB_ALIAS_PARAMS : (int)DC_ZONE_SVCB_DNS_PARAMS;   /* BIND check-svcb (SVCB only, not HTTPS) */
    /* PowerDNS data: PowerDNS 5.1 knows ohttp and tls-supported-groups and reads their values (a list of groups for key9), so a value that
     * breaks their rule stays an error there; a zone file takes it, as BIND 9.20 does (a karicheck warning, dns_svcb_registry_check()) */
    if (kind == DNS_RDF_OK && !code && (rec->type_code == 64 || rec->type_code == 65) && ctx && ctx->pdns_svc_names &&
        (why = dns_svcb_registry_check(sb, (size_t)n)) != NULL)
      code = (int)DC_ZONE_SVCB_PARAMS;
    free(sb);
    if (kind == DNS_RDF_OK && !code) return 0;
  }
  if (ctx && ctx->err_out) {
    if (code == (int)DC_ZONE_RDATA_UNENCODABLE) {
      /* the reason in the words of the rules of karicheck zone when a program that has them is running (error path only); else the type and what was written */
      if (zone_unencodable_explainer && zone_unencodable_explainer(rec, ctx->err_out->detail, sizeof(ctx->err_out->detail))) {
        why = ctx->err_out->detail;
      } else {
        size_t o = (size_t)snprintf(ctx->err_out->detail, sizeof(ctx->err_out->detail), "RDATA of the %s record does not fit its type (cannot be encoded in wire format):", rec->type ? rec->type : "?");
        for (int i = 0; i < rec->rdata_count && o + 2 < 240; i++)
          o += (size_t)snprintf(ctx->err_out->detail + o, sizeof(ctx->err_out->detail) - o, " %.60s", rec->rdata[i] ? rec->rdata[i] : "");
        why = ctx->err_out->detail;
      }
    }
    ctx->err_out->error_message = why;
    ctx->err_out->error_offset = err_off;
    ctx->err_out->token_length = rec->type ? strlen(rec->type) : 0;
    ctx->err_out->diag_code = code;
  }
  return -1;
}

static int parse_zone_buffer_run(char *buf, size_t size, zone_arena_t *arena, parse_context_t *ctx,
                                 const zone_parse_state_t *st, bool finalize) {
  char *prev_owner = NULL;
  char **prev_owner_io = &prev_owner;
  char **origin_io = st->origin_io;
  char **default_ttl_str_io = st->ttl_io;
  char **ecs_tag_io = st->ecs_tag_io;
  char **loc_tag_io = st->loc_tag_io;
  if (!buf || !arena)
    return -1;
  if (size == 0)
    return (int)arena->count;   /* (an empty file holds no records, as a file of comments does; BIND takes an empty $INCLUDE) */
  char *p = buf, *end = buf + size;
  int in_parens = 0, in_quotes = 0, field_idx = 0;
  bool line_paren = false;          /* a '(' was read in this record (a $GENERATE line may have none: BIND, "unbalanced parentheses") */
  bool is_tag_def_line = false;
  bool owner_inherited = false;     /* fields[0] is the owner of the record before (a line that starts with a blank), not text of this line */
  char *fields[MAX_FIELDS], *token_start = NULL;
  bool field_quoted[MAX_FIELDS];   /* the token was written "like this" (fields[] has the quotes cut off) */
  size_t line_no = 1, rec_line = 1;   /* line of p, and the line the record being read starts on (only '\n' counts: the buffer is cut in place) */

STATE_START_LINE:
  if (p >= end)
    goto DONE;
  long_work_step();
  rec_line = line_no;
  if (ctx && !ctx->in_generate) ctx->cur_line = rec_line;   /* (the line of the record being read: an error says it, parse_zone_buffer()) */
  field_idx = 0;
  line_paren = false;
  in_quotes = 0;
  is_tag_def_line = false;
  owner_inherited = false;
  char *scan = p;
  while (scan < end && IS_SPACE(*scan)) scan++;
  if (scan < end && *scan == '$') {
    if ((end - scan >= 13 && strncasecmp(scan, "$LOCATION-TAG", 13) == 0 && (scan + 13 >= end || IS_SPACE(scan[13]))) ||
        (end - scan >= 15 && strncasecmp(scan, "$ECS-SUBNET-TAG", 15) == 0 && (scan + 15 >= end || IS_SPACE(scan[15])))) {
      is_tag_def_line = true;
    }
  }
  if (IS_SPACE(*p)) {
    /* review zone_parser [2]: a line of blanks, or blanks and a comment, is an empty line (RFC 1035 5.1, as BIND
     * reads it), not a record of the previous owner without a type */
    if (scan >= end || IS_NEWLINE(*scan) || *scan == ';') {
      p = scan;
      goto STATE_FIND_TOKEN;
    }
    if (*prev_owner_io) {
      owner_inherited = true;
      field_quoted[field_idx] = false;
      fields[field_idx++] = *prev_owner_io;
    } else {
      /* review low L4 dns_zone_parser.c [3]: a record that starts with a blank takes the owner of the one before it (RFC 1035 5.1);
       * with none, the TTL / type token would have been read as the owner name.  BIND: "no current owner name" */
      if (ctx && ctx->err_out) {
        ctx->err_out->error_message = "no current owner name (a line that starts with a blank needs a record before it)";
        ctx->err_out->error_offset = (size_t)(scan - buf);
        ctx->err_out->token_length = 0;
      }
      return -1;
    }
    goto SKIP_WHITESPACE;
  }
STATE_FIND_TOKEN:
  if (is_tag_def_line && p < end && (*p == '{' || *p == '}' || *p == ';')) {
    p++;
    goto STATE_FIND_TOKEN;
  }
  if (p >= end) {
    if (in_parens) {
      if (ctx && ctx->err_out) {
        ctx->err_out->error_message = "Unbalanced parenthesis: '(' was never closed before end of file";
        ctx->err_out->error_offset = (size_t)(buf ? (p - buf) : 0);
        ctx->err_out->token_length = 0;
      }
      return -1;
    }
    goto PROCESS_RECORD;
  }
  if (IS_SPACE(*p))
    goto SKIP_WHITESPACE;
  if (IS_NEWLINE(*p)) {
    if (*p == '\n') line_no++;
    *p++ = '\0';
    if (in_parens)
      goto STATE_FIND_TOKEN;
    goto PROCESS_RECORD;
  }
  if (*p == ';') {
    char *nl = memchr(p, '\n', end - p);
    if (!nl) {
      p = end;
      goto PROCESS_RECORD;
    }
    p = nl;
    goto STATE_FIND_TOKEN;
  }
  if (*p == '(') {
    if (in_parens) {
      if (ctx && ctx->err_out) {
        ctx->err_out->error_message = "Nested parentheses are not allowed in zone file records";
        ctx->err_out->error_offset = (size_t)(p - buf);
        ctx->err_out->token_length = 1;
      }
      return -1;
    }
    in_parens = 1;
    line_paren = true;
    *p++ = '\0';
    goto STATE_FIND_TOKEN;
  }
  if (*p == ')') {
    if (!in_parens) {
      if (ctx && ctx->err_out) {
        ctx->err_out->error_message = "Unmatched ')' with no preceding '(' in zone file record";
        ctx->err_out->error_offset = (size_t)(p - buf);
        ctx->err_out->token_length = 1;
      }
      return -1;
    }
    in_parens = 0;
    *p++ = '\0';
    goto STATE_FIND_TOKEN;
  }
  token_start = p;
  while (p < end) {
    if (*p == '\\') {
      /* RFC 1035 5.1: "\X" quotes the character X; a '\' that is the last byte of the file quotes nothing.  Kept, it ended the field and
       * then escaped the '.' that expand_domain_name() appends: "a\" read as the one label "a." (with the root origin, a name without its
       * final dot that the zone-file writer could not give back) or "a\.fuzz.test." (two labels instead of three).  BIND: unexpected end */
      if (p + 1 >= end) {
        if (ctx && ctx->err_out) {
          ctx->err_out->error_message = "a '\\' at the end of the file escapes nothing (RFC 1035 5.1: \\X quotes the character X)";
          ctx->err_out->error_offset = (size_t)(token_start - buf);
          ctx->err_out->token_length = (size_t)(end - token_start);
        }
        return -1;
      }
      /* Outside quotes a '\' before the end of the line escapes the line break: the LF (or CR) became an octet of the field and the next
       * line was joined into it, so "x CNAME a\" + "b A 192.0.2.2" read as the CNAME target "a\010b" and the record of b was lost.  A
       * line break ends the entry (RFC 1035 5.1: an entry may span lines only inside "( )"); BIND: unexpected end of input.  Inside
       * quotes "\" + LF stays an octet of the string, as in BIND */
      if (!in_quotes && IS_NEWLINE(p[1])) {
        if (ctx && ctx->err_out) {
          ctx->err_out->error_message = "a '\\' at the end of a line escapes nothing (RFC 1035 5.1: an entry continues on the next line only inside '( )')";
          ctx->err_out->error_offset = (size_t)(token_start - buf);
          ctx->err_out->token_length = (size_t)(p + 1 - token_start);
        }
        return -1;
      }
      p += 2;
      if (p[-1] == '\n') line_no++;
      continue;
    }
    if (*p == '"') {
      /* review Z-6: a quoted string is a field of its own (RFC 1035 s5.1; BIND's lexer ends a token at a '"').  `"abc"def` was the field
       * abc"def and `ab"c d"` one field with the quotes in it; both are an error now (BIND reads them as two fields).  The one quote that
       * may open inside a field is the value of a key=value pair (RFC 9460 s2.1: alpn="h2,h3"; BIND's qvpair token) */
      bool closing = in_quotes;
      if (!in_quotes && p != token_start && p[-1] != '=') {
        if (ctx && ctx->err_out) {
          ctx->err_out->error_message = "a '\"' inside a field (a quoted string must be a field of its own: put a blank before it)";
          ctx->err_out->error_offset = (size_t)(token_start - buf);
          ctx->err_out->token_length = (size_t)(p - token_start) + 1;
        }
        return -1;
      }
      in_quotes = !in_quotes;
      p++;
      if (closing && p < end && !IS_SPACE(*p) && !IS_NEWLINE(*p) && *p != ';' && *p != '(' && *p != ')' &&
          !(is_tag_def_line && (*p == '{' || *p == '}'))) {
        if (ctx && ctx->err_out) {
          ctx->err_out->error_message = "text right after a closing '\"' (a quoted string must be a field of its own: put a blank after it)";
          ctx->err_out->error_offset = (size_t)(token_start - buf);
          ctx->err_out->token_length = (size_t)(p - token_start) + 1;
        }
        return -1;
      }
      continue;
    }
    if (!in_quotes) {
      if (IS_SPACE(*p) || IS_NEWLINE(*p) || *p == ';' || *p == '(' || *p == ')' ||
          (is_tag_def_line && (*p == '{' || *p == '}')))
        break;
    } else {
      if (IS_NEWLINE(*p)) {
        if (ctx && ctx->err_out) {
            ctx->err_out->error_message = "Unterminated quoted string (closing '\"' missing before end of line)";
            ctx->err_out->error_offset = token_start - buf;
            ctx->err_out->token_length = (size_t)(p - token_start);
        }
        return -1;
      }
    }
    p++;
  }

  if (p >= end && in_quotes) {
    if (ctx && ctx->err_out) {
        ctx->err_out->error_message = "Unterminated quoted string (missing closing '\"' at end of file)";
        ctx->err_out->error_offset = token_start - buf;
        ctx->err_out->token_length = (size_t)(p - token_start);
    }
    return -1;
  }

          if (field_idx < MAX_FIELDS) {
            field_quoted[field_idx] = false;
            fields[field_idx++] = token_start;
          } else {
            if (ctx && ctx->err_out) {
                ctx->err_out->error_message = "Too many fields in a single record (exceeds MAX_FIELDS)";
                ctx->err_out->error_offset = token_start - buf;
                ctx->err_out->token_length = (size_t)(p - token_start);
            }
            return -1;
          }
          
          // ファイル末尾に到達した場合でも、最後のトークンのクォートを除去する
          if (p >= end) {
            if (in_parens) {
              if (ctx && ctx->err_out) {
                ctx->err_out->error_message = "Unbalanced parenthesis: '(' was never closed before end of file";
                ctx->err_out->error_offset = (size_t)(buf ? (p - buf) : 0);
                ctx->err_out->token_length = 0;
              }
              return -1;
            }
            if (field_idx > 0) {
                if (fields[field_idx - 1][0] == '"') {
                    field_quoted[field_idx - 1] = true;
                    fields[field_idx - 1]++;
                    size_t t_len = strlen(fields[field_idx - 1]);
                    if (t_len > 0 && fields[field_idx - 1][t_len - 1] == '"')
                        fields[field_idx - 1][t_len - 1] = '\0';
                }
            }
            goto PROCESS_RECORD;
          }
  char delimiter = *p;
  if (delimiter == '\n') line_no++;
  *p++ = '\0';
  if (field_idx > 0) {
      if (fields[field_idx - 1][0] == '"') {
          field_quoted[field_idx - 1] = true;
          fields[field_idx - 1]++;
          size_t t_len = strlen(fields[field_idx - 1]);
          if (t_len > 0 && fields[field_idx - 1][t_len - 1] == '"')
              fields[field_idx - 1][t_len - 1] = '\0';
      }
  }
  if (IS_SPACE(delimiter) || (is_tag_def_line && (delimiter == '{' || delimiter == '}')))
    goto SKIP_WHITESPACE;
  if (IS_NEWLINE(delimiter)) {
    if (in_parens)
      goto STATE_FIND_TOKEN;
    goto PROCESS_RECORD;
  }
  if (delimiter == '(') {
    if (in_parens) {
      if (ctx && ctx->err_out) {
        ctx->err_out->error_message = "Nested parentheses are not allowed in zone file records";
        ctx->err_out->error_offset = (size_t)(p - 1 - buf);
        ctx->err_out->token_length = 1;
      }
      return -1;
    }
    in_parens = 1;
    line_paren = true;
    goto STATE_FIND_TOKEN;
  }
  if (delimiter == ')') {
    if (!in_parens) {
      if (ctx && ctx->err_out) {
        ctx->err_out->error_message = "Unmatched ')' with no preceding '(' in zone file record";
        ctx->err_out->error_offset = (size_t)(p - 1 - buf);
        ctx->err_out->token_length = 1;
      }
      return -1;
    }
    in_parens = 0;
    goto STATE_FIND_TOKEN;
  }
  if (delimiter == ';') {
    if (!is_tag_def_line) {
      char *nl = memchr(p, '\n', end - p);
      if (!nl) {
        p = end;
        goto PROCESS_RECORD;
      }
      p = nl;
      goto STATE_FIND_TOKEN;
    } else {
      goto STATE_FIND_TOKEN;
    }
  }
SKIP_WHITESPACE:
  while (p < end && IS_SPACE(*p))
    p++;
  goto STATE_FIND_TOKEN;
PROCESS_RECORD:
  if (in_parens) {   /* (a ';' comment that runs to the end of the text with no line break after it: the record is not closed) */
    if (ctx && ctx->err_out) {
      ctx->err_out->error_message = "Unbalanced parenthesis: '(' was never closed before end of file";
      ctx->err_out->error_offset = (size_t)(buf ? (p - buf) : 0);
      ctx->err_out->token_length = 0;
    }
    return -1;
  }
  if (field_idx == 0) {
    if (p < end)
      goto STATE_START_LINE;
    goto DONE;
  }
  if (ctx && !ctx->in_generate) ctx->cur_line = rec_line;
  arena->read_line = ctx ? ctx->cur_line : rec_line;
  /* A directive takes a fixed number of fields: "$TTL 60 x", "$ORIGIN a. x", "$INCLUDE f a. x" are refused by BIND ("extra input text",
   * lib/dns/master.c); the rest was dropped here.  (A comment after them is no field.  $GENERATE: process_generate().)  The KariDNS
   * directives $LOCATION and $ECS-SUBNET take one tag the same way. */
  if (fields[0][0] == '$') {
    int max = strcasecmp(fields[0], "$ORIGIN") == 0 || strcasecmp(fields[0], "$TTL") == 0 || strcasecmp(fields[0], "$LOCATION") == 0 ||
              strcasecmp(fields[0], "$ECS-SUBNET") == 0 ? 2 : strcasecmp(fields[0], "$INCLUDE") == 0 ? 3 : 0;
    if (max > 0 && field_idx > max) {
      if (ctx && ctx->err_out) {
        snprintf(ctx->err_out->detail, sizeof(ctx->err_out->detail), "extra input text: %s takes %d field%s", fields[0], max - 1,
                 max == 2 ? "" : "s");
        ctx->err_out->error_message = ctx->err_out->detail;
        ctx->err_out->error_offset = (size_t)(fields[max] - buf);
        ctx->err_out->token_length = strlen(fields[max]);
      }
      return -1;
    }
  }
  if (fields[0][0] == '$' && strcasecmp(fields[0], "$ORIGIN") == 0) {
    if (field_idx < 2) {
      /* review low L4 dns_zone_parser.c [13]: BIND (master.c) refuses "$ORIGIN" without a name */
      if (ctx && ctx->err_out) {
        ctx->err_out->error_message = "$ORIGIN requires a domain name";
        ctx->err_out->error_offset = (size_t)(fields[0] - buf);
        ctx->err_out->token_length = strlen(fields[0]);
      }
      return -1;
    }
    {
      /* RFC 1035 §5.1: 相対名の $ORIGIN は現在の origin を補って絶対名にする (R-22 d) */
      char *new_origin = expand_domain_name(fields[1], *origin_io, arena);
      if (!new_origin) {
        if (ctx && ctx->err_out) ctx->err_out->error_message = "Out of memory";
        return -1;
      }
      if (!validate_domain_name_length(new_origin, ctx ? ctx->err_out : NULL, fields[1], buf)) {
        return -1;
      }
      *origin_io = new_origin;
    }
    if (p < end)
      goto STATE_START_LINE;
    goto DONE;
  }
    if (fields[0][0] == '$' && strcasecmp(fields[0], "$INCLUDE") == 0) {
        if (process_include(fields, field_idx, arena, ctx, st, buf) < 0)
            return -1;
        if (p < end)
            goto STATE_START_LINE;
        goto DONE;
    }
    if (fields[0][0] == '$' && strcasecmp(fields[0], "$GENERATE") == 0) {
        if (line_paren) {   /* BIND (master.c generate(), the line is read again as text): "unbalanced parentheses" */
            if (ctx && ctx->err_out) {
                ctx->err_out->error_message = "unbalanced parentheses (a $GENERATE statement has none)";
                ctx->err_out->error_offset = (size_t)(fields[0] - buf);
                ctx->err_out->token_length = strlen(fields[0]);
            }
            return -1;
        }
        if (process_generate(fields, field_idx, arena, ctx, st, buf) != 0)
            return -1;
        if (p < end)
            goto STATE_START_LINE;
        goto DONE;
    }
  if (fields[0][0] == '$' && strcasecmp(fields[0], "$TTL") == 0) {
    /* BIND 9.20 ARM 3.5.5.4: "Valid TTLs are of the range 0-2147483647 seconds"; a value that is not a TTL is an error (it used to
     * become 3600 without a word) */
    uint32_t dtv;
    if (field_idx < 2 || !parse_ttl_strict(fields[1], 2147483647u, &dtv)) {
      if (ctx && ctx->err_out) {
        ctx->err_out->error_message = field_idx < 2 ? "$TTL requires a value"
                                                    : "Invalid $TTL value (expected 0-2147483647 seconds, or units such as 1h30m)";
        ctx->err_out->error_offset = (size_t)((field_idx < 2 ? fields[0] : fields[1]) - buf);
        ctx->err_out->token_length = strlen(field_idx < 2 ? fields[0] : fields[1]);
      }
      return -1;
    }
    *default_ttl_str_io = fields[1];
    if (p < end)
      goto STATE_START_LINE;
    goto DONE;
  }
  if (fields[0][0] == '$' && (strcasecmp(fields[0], "$ECS-SUBNET") == 0 || strcasecmp(fields[0], "$LOCATION") == 0) && field_idx > 1 &&
      strlen(fields[1]) > ZONE_TAG_NAME_MAX) {
    if (ctx && ctx->err_out) {   /* review Z-6: no definition can have such a name (above) */
      ctx->err_out->error_message = "tag name longer than 63 characters";
      ctx->err_out->error_offset = (size_t)(fields[1] - buf);
      ctx->err_out->token_length = strlen(fields[1]);
    }
    return -1;
  }
  if (fields[0][0] == '$' && strcasecmp(fields[0], "$ECS-SUBNET") == 0) {
    if (field_idx > 1) {
      if (fields[1][0] == '\0' || strcasecmp(fields[1], "none") == 0 || strcasecmp(fields[1], "default") == 0) {
        *ecs_tag_io = NULL;
      } else {
        *ecs_tag_io = arena_strdup(arena, fields[1]);
        if (!*ecs_tag_io) {   /* (NULL is "for every client": the records below would lose their tag) */
          if (ctx && ctx->err_out) ctx->err_out->error_message = "Out of memory";
          return -1;
        }
      }
    } else {
      *ecs_tag_io = NULL; /* タグ省略時はnone扱い */
    }
    if (p < end)
      goto STATE_START_LINE;
    goto DONE;
  }
  if (fields[0][0] == '$' && strcasecmp(fields[0], "$LOCATION") == 0) {
    if (field_idx > 1) {
      if (fields[1][0] == '\0' || strcasecmp(fields[1], "none") == 0 || strcasecmp(fields[1], "default") == 0) {
        *loc_tag_io = NULL;
      } else {
        *loc_tag_io = arena_strdup(arena, fields[1]);
        if (!*loc_tag_io) {
          if (ctx && ctx->err_out) ctx->err_out->error_message = "Out of memory";
          return -1;
        }
      }
    } else {
      *loc_tag_io = NULL; /* タグ省略時はnone扱い */
    }
    if (p < end)
      goto STATE_START_LINE;
    goto DONE;
  }
  if (fields[0][0] == '$' && (strcasecmp(fields[0], "$LOCATION-TAG") == 0 || strcasecmp(fields[0], "$ECS-SUBNET-TAG") == 0)) {
    bool is_loc = (strcasecmp(fields[0], "$LOCATION-TAG") == 0);
    if (field_idx < 3) {
      if (ctx && ctx->err_out) {
        ctx->err_out->error_message = is_loc ? "$LOCATION-TAG requires tag name and at least one CIDR"
                                             : "$ECS-SUBNET-TAG requires tag name and at least one CIDR";
        ctx->err_out->error_offset = (size_t)(fields[0] - buf);
        ctx->err_out->token_length = strlen(fields[0]);
      }
      return -1;
    }
    const char *raw_tag = fields[1];
    while (*raw_tag == '{' || *raw_tag == ' ' || *raw_tag == '\t') raw_tag++;
    /* review Z-6: a tag name is 1-63 characters (the database reader's rule, pdns_zone_add_tags()); a longer one was cut to 63 without a
     * word, so two names that differ after it were one tag */
    size_t ctlen = strlen(raw_tag);
    while (ctlen > 0 && (raw_tag[ctlen-1] == '}' || raw_tag[ctlen-1] == ';' || raw_tag[ctlen-1] == ' ' || raw_tag[ctlen-1] == '\t')) ctlen--;
    if (ctlen > ZONE_TAG_NAME_MAX) {
      if (ctx && ctx->err_out) {
        ctx->err_out->error_message = "tag name longer than 63 characters in tag definition";
        ctx->err_out->error_offset = (size_t)(fields[1] - buf);
        ctx->err_out->token_length = strlen(fields[1]);
      }
      return -1;
    }
    char clean_tag[ZONE_TAG_NAME_MAX + 1];
    memcpy(clean_tag, raw_tag, ctlen);
    clean_tag[ctlen] = '\0';
    if (ctlen == 0) {
      if (ctx && ctx->err_out) {
        ctx->err_out->error_message = "Invalid empty tag name in tag definition";
        ctx->err_out->error_offset = (size_t)(fields[1] - buf);
        ctx->err_out->token_length = strlen(fields[1]);
      }
      return -1;
    }

    char *cidrs_found[MAX_FIELDS];
    int cidr_count = 0;
    for (int fi = 2; fi < field_idx; fi++) {
      char *raw_cidr = fields[fi];
      while (*raw_cidr == '{' || *raw_cidr == ' ' || *raw_cidr == '\t') raw_cidr++;
      char clean_cidr[128];
      strncpy(clean_cidr, raw_cidr, sizeof(clean_cidr) - 1);
      clean_cidr[sizeof(clean_cidr) - 1] = '\0';
      size_t clen = strlen(clean_cidr);
      while (clen > 0 && (clean_cidr[clen-1] == '}' || clean_cidr[clen-1] == ';' || clean_cidr[clen-1] == ' ' || clean_cidr[clen-1] == '\t')) {
        clean_cidr[--clen] = '\0';
      }
      if (clen == 0) continue;
      cidrs_found[cidr_count] = strdup(clean_cidr);
      if (!cidrs_found[cidr_count]) { /* review dns_zone_parser.c [7] */
        for (int c = 0; c < cidr_count; c++) free(cidrs_found[c]);
        if (ctx && ctx->err_out) ctx->err_out->error_message = "Out of memory";
        return -1;
      }
      cidr_count++;
    }
    if (cidr_count == 0) {
      if (ctx && ctx->err_out) {
        ctx->err_out->error_message = is_loc ? "$LOCATION-TAG requires at least one CIDR"
                                             : "$ECS-SUBNET-TAG requires at least one CIDR";
        ctx->err_out->error_offset = (size_t)(fields[0] - buf);
        ctx->err_out->token_length = strlen(fields[0]);
      }
      return -1;
    }
    ecs_tag_def_t **target_tags = is_loc ? &arena->bind_location_tags : &arena->bind_ecs_tags;
    int *target_count = is_loc ? &arena->bind_location_tag_count : &arena->bind_ecs_tag_count;
    ecs_tag_def_t *new_tags = realloc(*target_tags, sizeof(ecs_tag_def_t) * (*target_count + 1));
    if (!new_tags) {
      for (int c = 0; c < cidr_count; c++) free(cidrs_found[c]);
      if (ctx && ctx->err_out) ctx->err_out->error_message = "Out of memory";
      return -1;
    }
    *target_tags = new_tags;
    ecs_cidr_entry_t *cidrs = calloc(cidr_count, sizeof(ecs_cidr_entry_t));
    if (!cidrs) {
      for (int c = 0; c < cidr_count; c++) free(cidrs_found[c]);
      if (ctx && ctx->err_out) ctx->err_out->error_message = "Out of memory";
      return -1;
    }
    for (int c = 0; c < cidr_count; c++) {
      cidrs[c].cidr = cidrs_found[c];
      /* review low L4 dns_zone_parser.c [8]: an entry that is not an address or CIDR never matches; say so now */
      if (!cidr_entry_parse(&cidrs[c].parsed, cidrs[c].cidr)) {
        if (ctx && ctx->err_out) {
          snprintf(ctx->err_out->detail, sizeof(ctx->err_out->detail), "%s: '%.100s' is not an address or CIDR",
                   is_loc ? "$LOCATION-TAG" : "$ECS-SUBNET-TAG", cidrs[c].cidr);
          ctx->err_out->error_message = ctx->err_out->detail;
          ctx->err_out->error_offset = (size_t)(fields[0] - buf);
          ctx->err_out->token_length = strlen(fields[0]);
        }
        for (int d = 0; d < cidr_count; d++) free(cidrs_found[d]);
        free(cidrs);
        return -1;
      }
    }
    char *tag_copy = strdup(clean_tag);
    if (!tag_copy) { /* review dns_zone_parser.c [7] */
      for (int d = 0; d < cidr_count; d++) free(cidrs_found[d]);
      free(cidrs);
      if (ctx && ctx->err_out) ctx->err_out->error_message = "Out of memory";
      return -1;
    }
    (*target_tags)[*target_count].tag = tag_copy;
    (*target_tags)[*target_count].cidrs = cidrs;
    (*target_tags)[*target_count].cidr_count = cidr_count;
    (*target_count)++;

    if (p < end)
      goto STATE_START_LINE;
    goto DONE;
  }
  if (fields[0][0] == '$' && !owner_inherited) {   /* (an inherited owner like "$svc.example.test." is a name, not a directive) */
    /* review low L4 dns_zone_parser.c [13]: BIND (master.c, "unknown $ directive") refuses a $WORD that is none of its directives; it
     * used to become the owner name of a record ("$foo.") */
    if (ctx && ctx->err_out) {
      snprintf(ctx->err_out->detail, sizeof(ctx->err_out->detail), "unknown directive '%.100s'", fields[0]);
      ctx->err_out->error_message = ctx->err_out->detail;
      ctx->err_out->error_offset = (size_t)(fields[0] - buf);
      ctx->err_out->token_length = strlen(fields[0]);
    }
    return -1;
  }
    dns_record_t *rec = arena_alloc_record(arena, ctx, owner_inherited ? scan : fields[0], buf);
    if (!rec) return -1;
    rec->ecs_subnet_tag = *ecs_tag_io;
    rec->bind_location_tag = *loc_tag_io;
  /* where the owner is written; an owner taken from the record before is no text of this line (a pointer into other memory): the line starts there instead */
  const char *owner_tok = owner_inherited ? scan : fields[0];
  rec->name = expand_domain_name(fields[0], *origin_io, arena);
  if (!rec->name) {
      if (ctx && ctx->err_out) {
          ctx->err_out->error_message = "Failed to allocate memory for domain name";
          ctx->err_out->error_offset = (size_t)(owner_tok - buf);
          ctx->err_out->token_length = strlen(owner_tok);
      }
      return -1;
  }
  if (!validate_domain_name_length(rec->name, ctx ? ctx->err_out : NULL, owner_tok, buf)) {
      return -1;
  }
  *prev_owner_io = rec->name;
  rec->ttl = NULL;
  rec->class_str = NULL;
  rec->type = NULL;
  rec->rdata_count = 0;
  /* RFC 1035 §5.1: <owner> [<TTL>] [<class>] <type> <RDATA>。TTL と class は順不同で各 1 回
   * (2 つ目は型として読むので、BIND と同じく不正な型になる)。 */
  char *explicit_ttl = NULL;
  uint16_t class_val = 1; // クラス省略時は IN (BIND はゾーンのクラスを使う。KariDNS のゾーンは IN)
  int i = 1;
  while (i < field_idx) {
    char first_char = fields[i][0];
    uint16_t cls;
    if (!explicit_ttl && first_char >= '0' && first_char <= '9')
      explicit_ttl = fields[i];
    else if (!rec->class_str && parse_class_token(fields[i], &cls)) {
      if (!class_allowed_in_zone_data(cls)) {
        if (ctx && ctx->err_out) {
          ctx->err_out->error_message = "Class not allowed in zone data (0, NONE, ANY or a reserved class)";
          ctx->err_out->error_offset = (size_t)(fields[i] - buf);
          ctx->err_out->token_length = strlen(fields[i]);
        }
        return -1;
      }
      upcase_in_place(fields[i]);
      rec->class_str = fields[i];
      class_val = cls;
    } else {
      rec->type = fields[i];
      i++;
      break;
    }
    i++;
  }
  {
    /* The zone has one class: the class of its first record.  BIND takes it from the configuration and refuses a record of another class
     * ("class 'CH' != zone class 'IN'", lib/dns/master.c load_text(), DNS_R_BADCLASS); a record without a class has the zone's. */
    uint16_t zclass = arena->count > 1 ? arena->records[0].class_val : 0;
    if (zclass != 0) {
      if (rec->class_str && class_val != zclass) {
        if (ctx && ctx->err_out) {
          char a[16], b[16];
          zone_class_name(class_val, a);
          zone_class_name(zclass, b);
          snprintf(ctx->err_out->detail, sizeof(ctx->err_out->detail), "class '%s' != zone class '%s'", a, b);
          ctx->err_out->error_message = ctx->err_out->detail;
          ctx->err_out->error_offset = (size_t)(rec->class_str - buf);
          ctx->err_out->token_length = strlen(rec->class_str);
        }
        return -1;
      }
      class_val = zclass;
    }
  }
  /* 末尾が base64 / 16 進の 1 フィールド (鍵・署名・ダイジェスト) の型は、その値を空白で区切って何行にも分けて
   * 書ける (RFC 4034 §2.2/§3.2 等)。ML-DSA-44 (algorithm 18) の RRSIG 署名は base64 で 3228 文字あり、
   * dnssec-signzone などの出力では MAX_RDATA を超える数の断片に分かれるので、超えるときは末尾の断片を
   * 1 フィールドに連結する (エンコーダは断片を連結して復号するので、結果のワイヤ形式は変わらない)。 */
  /* review low L4 dns_zone_parser.c [5]: RFC 3597 s5 "\# <length> <hex>" is the unquoted token \# right after the type.  It is read from the
   * token as written: once the fields are unescaped, a quoted "\#" or "#" (TXT "#" "1" "ab") looks just like it.  raw_generic stays
   * true for the records this function rewrites into that form (ALIAS, LUA, EID, NIMLOC); their rdata[0] is the literal \# */
  bool raw_generic = i < field_idx && !field_quoted[i] && strcmp(fields[i], "\\#") == 0;
  int txt_wire_from = -1, txt_wire_to = -1;   /* I5: a TXT-like RR with more character-strings than MAX_RDATA */
  if (field_idx - i > MAX_RDATA && rec->type) {
    uint16_t tc = get_type_code(rec->type);
    int lead = trailing_blob_lead_fields(tc);
    /* "\# <len> <hex>" (RFC 3597 §5) of a whole-RDATA blob type: its tokens are the length and the hex, not one value to join */
    bool generic_tok = raw_generic;
    if (generic_tok) {
      /* RFC 3597 section 5: "\# <length> <hex>", the hex digits in any number of tokens, for every type: they are the RDATA octets, whatever
       * the type's own text form is, so the tokens after the length are joined into one (dns_generic_rdata_parse() reads them as one) */
      if (i + 2 < field_idx) field_idx = join_trailing_fields(fields, i + 2, field_idx);
    } else if (lead >= 0 && i + lead < field_idx)
      field_idx = join_trailing_fields(fields, i + lead, field_idx);
    else if (zone_txt_like(tc) && !generic_tok) {
      /* I5, RFC 1035 §3.3.14: TXT (and SPF, NINFO, AVC, RESINFO, WALLET, the same wire form) is "one or more <character-string>s" with no
       * count; more strings than the text fields hold are encoded straight into the wire form below (the RR is served and
       * transferred as it is, like one with a NUL octet from a transfer), not refused */
      txt_wire_from = i;
      txt_wire_to = field_idx;
      field_idx = i;
    }
  }
  /* S5: rdata[] は個数ぶんだけ arena に持つ (EID/NIMLOC の書き換えだけは下で 3 個の配列に取り直す) */
  {
    int nrd = field_idx - i < MAX_RDATA ? field_idx - i : MAX_RDATA;
    if (nrd > 0) {
      if (!arena_record_alloc_rdata(arena, rec, nrd)) {
        if (ctx && ctx->err_out) {
          ctx->err_out->error_message = "Out of memory";
          ctx->err_out->error_offset = (size_t)(fields[i] - buf);
          ctx->err_out->token_length = strlen(fields[i]);
        }
        return -1;
      }
    }
  }
  const int rdata_first = i;   /* field_quoted[rdata_first + j]: rdata[j] was a quoted string */
  while (i < field_idx && rec->rdata_count < MAX_RDATA)
    rec->rdata[rec->rdata_count++] = fields[i++];

  if (i < field_idx) {
    if (ctx && ctx->err_out) {
      ctx->err_out->error_message = "Too many rdata fields on record (exceeds MAX_RDATA limit)";
      ctx->err_out->error_offset = (size_t)(fields[i] - buf);
      ctx->err_out->token_length = strlen(fields[i]);
    }
    return -1;
  }
    
  if (!rec->type) {
    if (ctx && ctx->err_out) {
      ctx->err_out->error_message = "Missing record type";
      ctx->err_out->error_offset = (size_t)(owner_tok - buf);
      ctx->err_out->token_length = 1;
    }
    return -1;
  }
  
  const char *type_src = rec->type;   /* (the type token as written, in buf: error offsets are taken from it, not from an arena copy) */
  bool pdns_type = false;   /* ALIAS / LUA, rewritten to TYPE65401 / TYPE65402 below: their fields are no BIND RDATA (and are unescaped in place) */
  if (strcasecmp(rec->type, "ALIAS") == 0 || strcasecmp(rec->type, "LUA") == 0) {
    if (zone_pdns_type_rewrite(rec, toupper((unsigned char)rec->type[0]) == 'A', *origin_io, arena, ctx, buf) != 0)
      return -1;
    raw_generic = true;   /* (rdata[] is now "\# <len> <hex>") */
    pdns_type = true;
  }
  rec->type_code = get_type_code(rec->type);
  if (rec->type_code == 0) {
    if (ctx && ctx->err_out) {
      ctx->err_out->error_message = "Unknown record type";
      ctx->err_out->error_offset = type_src - buf;
      ctx->err_out->token_length = strlen(rec->type);
    }
    return -1;
  }
  upcase_in_place(rec->type); // 型名は大文字小文字を区別しない (RFC 1035 §2.3.3)。以後は大文字の綴りで扱う

  /* Meta-types (OPT/TKEY/TSIG/IXFR/AXFR/MAILB/MAILA/ANY, and NXNAME per
   * RFC 9824) are QTYPE-only / synthesized-on-the-fly pseudo-RRs. They must
   * never be stored as zone data: doing so causes the record to be answered
   * and AXFR/IXFR'd to secondaries verbatim, and compliant secondaries such
   * as BIND and NSD will reject such a transfer with FORMERR. Reject the
   * zone load here instead of only warning at check-time. */
  if (is_meta_rrtype(rec->type_code)) {
    if (ctx && ctx->err_out) {
      ctx->err_out->error_message = "Meta-type RR must not be defined as zone data";
      ctx->err_out->error_offset = type_src - buf;
      ctx->err_out->token_length = strlen(rec->type);
    }
    return -1;
  }
  /* The lexer lets a '"' open after a '=' inside a field: that is the key="value" of a SvcParam (RFC 9460 2.1; BIND's qvpair token, which
   * only SVCB / HTTPS read).  In any other field BIND ends the token at the quote ("x TXT a=\"b\"" is the two strings a= and b, "x CAA 0
   * issue a=\"b\"" extra input text), where KariDNS kept one field with the quotes in it; the line is refused, as "ab\"c\"" is (review Z-6) */
  if (!pdns_type) {
    const bool svc = rec->type_code == 64 || rec->type_code == 65 || dns_type_has_deleginfos(rec->type_code);
    const int svc_from = rdata_first + (dns_type_has_deleginfos(rec->type_code) ? 0 : 2);   /* (SVCB: behind the priority and the target) */
    const int last = txt_wire_from >= 0 ? txt_wire_to : field_idx;   /* (the ALIAS / LUA rewrite has other rdata[] than the fields) */
    /* (an inherited owner is the name of the record before, written without the escapes of a zone file: a '"' in it is a label octet, not a quote of this line) */
    for (int k = owner_inherited ? 1 : 0; k < last; k++) {
      if (!fields[k] || field_quoted[k] || (svc && k >= svc_from)) continue;
      const char *q = fields[k];
      while (*q && *q != '"') q += (*q == '\\' && q[1]) ? 2 : 1;
      if (*q) {
        if (ctx && ctx->err_out) {
          ctx->err_out->error_message = "a '\"' inside a field (only a SvcParam of SVCB / HTTPS and a DelegInfo of DELEG / DELEGPARAM are written key=\"value\"; a quoted string must be a field of its own: put a blank before it)";
          ctx->err_out->error_offset = (size_t)(fields[k] - buf);
          ctx->err_out->token_length = strlen(fields[k]);
        }
        return -1;
      }
    }
  }
  
  /* TTL を省略したときの値 (R-22 c)。BIND (lib/dns/master.c) と同じ順で決める:
   * 明示した TTL > $TTL (RFC 2308 §4) > 最後に明示された TTL (RFC 1035 §5.1) >
   * TTL の手がかりが無い SOA ならその MINIMUM (以後の既定値になる) > 3600。 */
  uint32_t ttl_val = 0;
  bool ttl_val_known = false;
  if (explicit_ttl) {
    if (!parse_ttl_strict(explicit_ttl, 2147483647u, &ttl_val)) {
      if (ctx && ctx->err_out) {
        ctx->err_out->error_message = "Invalid TTL (expected 0-2147483647 seconds, or units such as 1h30m)";
        ctx->err_out->error_offset = (size_t)(explicit_ttl - buf);
        ctx->err_out->token_length = strlen(explicit_ttl);
      }
      return -1;
    }
    ttl_val_known = true;
  }
  /* The SOA fields refresh, retry, expire and minimum are written like TTLs (RFC 1035 §3.3.13; BIND parses them with
   * dns_ttl_fromtext): text that is not a number with optional units used to become 3600 in the SOA. */
  if (!raw_generic && rec->type_code == 6 && rec->rdata_count == 7) {
    /* the serial is a plain number up to 4294967295 (BIND soa_6.c fromtext_soa: a number token, then uint32_tobuffer); anything else rejects
     * the zone in BIND, here it used to be read as 0 or truncated */
    uint32_t serial_v;
    int serial_err;
    if (!parse_soa_serial_strict(rec->rdata[2], &serial_v, &serial_err)) {
      if (ctx && ctx->err_out) {
        ctx->err_out->error_message = serial_err == 2 ? "SOA serial out of range (expected 0-4294967295)"
                                                      : "Invalid SOA serial (expected a number 0-4294967295)";
        ctx->err_out->error_offset = (size_t)(rec->rdata[2] - buf);
        ctx->err_out->token_length = strlen(rec->rdata[2]);
      }
      return -1;
    }
    for (int sf = 3; sf <= 6; sf++) {
      uint32_t sv;
      if (!parse_ttl_strict(rec->rdata[sf], 0xFFFFFFFFu, &sv)) {
        if (ctx && ctx->err_out) {
          ctx->err_out->error_message = "Invalid SOA refresh/retry/expire/minimum value (expected a number, or units such as 1h30m)";
          ctx->err_out->error_offset = (size_t)(rec->rdata[sf] - buf);
          ctx->err_out->token_length = strlen(rec->rdata[sf]);
        }
        return -1;
      }
    }
  }
  if (explicit_ttl) {
    rec->ttl = explicit_ttl;
    *st->last_ttl_io = explicit_ttl;
  } else if (*default_ttl_str_io) {
    rec->ttl = *default_ttl_str_io;
  } else if (*st->last_ttl_io) {
    rec->ttl = *st->last_ttl_io;
  } else if (!raw_generic && rec->type_code == 6 && rec->rdata_count == 7) {
    rec->ttl = rec->rdata[6];
    *default_ttl_str_io = rec->rdata[6];
  }
  if (ttl_val_known) {
    rec->ttl_value = ttl_val;
  } else if (rec->ttl) {
    /* $TTL and the earlier explicit TTLs were checked when they were read; the SOA minimum above (0xFFFFFFFF allowed there) is
     * clamped to 2147483647 like a transferred one (RFC 8767 §4) */
    rec->ttl_value = parse_ttl_value(rec->ttl);
  } else {
    rec->ttl_value = 3600;
    if (ctx) {
      if (ctx->no_ttl_count == 0) {
        ctx->first_no_ttl_owner = rec->name;
        ctx->first_no_ttl_file = ctx->cur_file;
        ctx->first_no_ttl_line = ctx->cur_line;
      }
      ctx->no_ttl_count++;
    }
  }
  rec->class_val = class_val;
  
  // A-1: Unescape fields appropriately
  // Owner name, type, class, ttl are handled without unescaping.
  // RDATA fields are unescaped UNLESS they are domain name fields.
  // The tokens of "\# <len> <hex>" are not text (RFC 3597 s5): a backslash in them is no escape, the hex test refuses it.
  const bool txt_like = zone_txt_like(rec->type_code);
  size_t txt_len[MAX_RDATA];   /* TXT-like: the octets of each string after unescaping (a \000 stays in) */
  bool txt_nul = false;
  for (int j = 0; j < rec->rdata_count && !raw_generic; j++) {
      /* a domain name keeps its escapes: expand_domain_name() and the name writer read them ("a\.b" is one label) */
      bool is_domain_name = zone_rdata_name_field(rec->type_code, j);
      if ((rec->type_code == 64 || rec->type_code == 65) && j >= 2) {
          txt_len[j] = 0;   /* a SvcParam: put in its canonical form below, not unescaped */
      } else if (dns_type_has_deleginfos(rec->type_code)) {
          txt_len[j] = 0;   /* a DelegInfo: zone_deleg_to_wire() reads the escapes */
      } else if (!is_domain_name) {
          const char *bad = unescape_string_in_place(rec->rdata[j], txt_like, &txt_len[j]);
          if (bad) {
              if (ctx && ctx->err_out) {
                  ctx->err_out->error_message = bad;
                  ctx->err_out->error_offset = (size_t)(rec->rdata[j] - buf);
                  ctx->err_out->token_length = strlen(rec->rdata[j]);
              }
              return -1;
          }
          if (txt_like && txt_len[j] != strlen(rec->rdata[j])) txt_nul = true;
      } else {
          txt_len[j] = 0;
      }
  }

  if (txt_like && !raw_generic) {
    for (int j = 0; j < rec->rdata_count; j++) {
      if (txt_len[j] > 255) {
        note_long_txt(ctx, rec->name);
        break;
      }
    }
  }

  rec->generic_len = 0;
  rec->generic_data = NULL;
  if (txt_wire_from >= 0) {
    /* I5: the character-strings of a long TXT, each unescaped and cut into 255-octet pieces as serialize_dns_record()
     * does for the text fields, kept as the RDATA octets (RFC 3597 §5 form; the whole RDATA fits a 16-bit RDLENGTH) */
    size_t lens[MAX_FIELDS];
    for (int j = txt_wire_from; j < txt_wire_to; j++) {
      const char *bad = unescape_string_in_place(fields[j], true, &lens[j]);
      if (bad) {
        zone_generic_rdata_error(ctx, type_src, buf, bad);
        return -1;
      }
    }
    if (zone_txt_blob(ctx, arena, rec, buf, fields + txt_wire_from, lens + txt_wire_from, txt_wire_to - txt_wire_from) != 0) return -1;
  } else if (txt_nul) {
    /* review low L4 dns_zone_parser.c [4]: a string with a \000 octet is no NUL-terminated C string; the RDATA is kept as the octets, like
     * a long TXT (RFC 1035 3.3.14: a <character-string> holds any octet; BIND takes \000) */
    if (zone_txt_blob(ctx, arena, rec, buf, rec->rdata, txt_len, rec->rdata_count) != 0) return -1;
  }
  /* Types BIND takes only in the RFC 3597 "\# <len> <hex>" form.  NULL (10): null_10.c fromtext_null() always returns
   * DNS_R_SYNTAX.  UINFO/UID/GID/UNSPEC (100-103): BIND 9.18/9.20 gen.c registers only the names (no rdata module), so
   * dns_rdata_fromtext() gives DNS_R_UNKNOWN for anything but "\#".  Text fields could not be encoded for them (the lint
   * pass would only report "cannot be serialized"), so the line is refused here, as BIND refuses the zone. */
  bool generic_form = raw_generic && rec->rdata_count >= 1;
  if (!generic_form && (rec->type_code == 10 || (rec->type_code >= 100 && rec->type_code <= 103))) {
    zone_generic_rdata_error(ctx, type_src, buf, "This record type has no text form; write the RDATA in the RFC 3597 \\# form");
    return -1;
  }
  /* EID (31) / NIMLOC (32) have no dedicated wire encoder; the server always serves them via the RFC 3597 generic form.
   * Their text form (BIND in_1/eid_31.c, nimloc_32.c fromtext: isc_hex_tobuffer(lexer, target, isc_one_or_more)) is hex
   * digits in one or more tokens with no "\# len" prefix: the tokens are concatenated, an odd number of digits or a
   * non-hex character is refused, and the result is rewritten into an equivalent "\# <len> <hex>" generic record. */
  if ((rec->type_code == 31 || rec->type_code == 32) && !generic_form) {
    size_t hexlen = 0;
    const char *bad = NULL;
    for (int j = 0; j < rec->rdata_count; j++) {
      size_t l = strlen(rec->rdata[j]);
      if (strspn(rec->rdata[j], "0123456789abcdefABCDEF") != l) bad = "EID/NIMLOC RDATA contains a non-hexadecimal character";
      hexlen += l;
    }
    if (!bad && hexlen == 0) bad = "EID/NIMLOC RDATA is empty";
    else if (!bad && (hexlen % 2) != 0) bad = "EID/NIMLOC RDATA has an odd number of hex digits";
    else if (!bad && hexlen / 2 > 65535) bad = "EID/NIMLOC RDATA is longer than 65535 octets";
    if (bad) {
      zone_generic_rdata_error(ctx, type_src, buf, bad);
      return -1;
    }
    char lenbuf[16];
    snprintf(lenbuf, sizeof(lenbuf), "%zu", hexlen / 2);
    char *joined = (char *)arena_alloc(arena, hexlen + 1);
    char *lenstr = arena_strdup(arena, lenbuf);
    char *marker = arena_strdup(arena, "\\#");
    if (!joined || !lenstr || !marker) {
      zone_generic_rdata_error(ctx, type_src, buf, "Out of memory");
      return -1;
    }
    size_t w = 0;
    for (int j = 0; j < rec->rdata_count; j++) {
      size_t l = strlen(rec->rdata[j]);
      memcpy(joined + w, rec->rdata[j], l);
      w += l;
    }
    joined[w] = '\0';
    if (!arena_record_alloc_rdata(arena, rec, 3)) return -1;
    rec->rdata[0] = marker;
    rec->rdata[1] = lenstr;
    rec->rdata[2] = joined;
    rec->rdata_count = 3;
    raw_generic = true;
  }
  /* Where each RDATA field was written in buf: an error says it by the offset into buf, and the expanded names below are not in buf
   * (a pointer difference of two allocations is no offset) */
  const char *rdata_src[MAX_RDATA];
  for (int j = 0; j < rec->rdata_count; j++) rdata_src[j] = rec->rdata[j];
  /* A SvcParam of SVCB / HTTPS is kept in its canonical text form (dns_svcparam_canon()), not unescaped: its value is a char-string that
   * may be quoted (RFC 9460 2.1, Appendix A), decoded by the encoder, so that key="a\"b", key=\"ab\", a \000 octet and the value-list
   * escapes of alpn (alpn="f\\\\oo\\,bar,h2" is f\oo,bar and h2, Figure 10) keep their meaning.  The writers write that form as it is.
   * (It used to be unescaped with the quotes kept, and written as alpn=\"h2,h3\", which BIND reads as the alpn-id "h2,h3" in quotes.) */
  for (int j = 2; (rec->type_code == 64 || rec->type_code == 65) && !raw_generic && j < rec->rdata_count; j++) {
    const char *why = NULL;
    size_t cap = 4 * strlen(rec->rdata[j]) + 4;
    char *canon = (char *)arena_alloc(arena, cap);
    if (canon && !(ctx && ctx->pdns_svc_names) && dns_svcparam_pdns_name(rec->rdata[j]))
      why = "SvcParamKey ohttp / tls-supported-groups: a zone file writes key8 / key9 (BIND 9.20 does not know the names: syntax error)";
    if (!canon || why || dns_svcparam_canon(rec->rdata[j], canon, cap, &why) == (size_t)-1) {
      if (ctx && ctx->err_out) {
        ctx->err_out->error_message = canon ? why : "Out of memory";
        ctx->err_out->error_offset = (size_t)(rdata_src[j] - buf);
        ctx->err_out->token_length = strlen(rdata_src[j]);
      }
      return -1;
    }
    rec->rdata[j] = canon;
  }
  if (dns_type_has_deleginfos(rec->type_code) && !raw_generic &&
      zone_deleg_to_wire(rec, field_quoted + rdata_first, *origin_io, arena, ctx, (size_t)(type_src - buf), strlen(type_src)) != 0)
    return -1;
  if (!raw_generic && !zone_text_numeric_fields(rec, arena)) {
    if (ctx && ctx->err_out) {
      ctx->err_out->error_message = "Out of memory";
      ctx->err_out->error_offset = (size_t)(type_src - buf);
      ctx->err_out->token_length = strlen(type_src);
    }
    return -1;
  }
  if (raw_generic) {   /* (a bare "\#" with no length is an error from dns_generic_rdata_parse(), as in BIND, not text RDATA) */
    /* RFC 3597 section 5: "\# <length> <hex rdata>". The declared length is a decimal number, the rdata is an
     * even number of hex digits (possibly split into several tokens) and its size MUST equal <length>. Anything
     * else used to be "repaired" silently (non-hex skipped, short data padded, long data cut off), which let a
     * malformed record be served as if it were valid (e.g. a 3-byte A record). */
    /* One implementation with dag's UPDATE operands: dns_generic_rdata_parse() (length, hex, fixed sizes, and the
     * D15-2 rule that the RDATA must be valid for the type). */
    uint8_t *tmp = (uint8_t *)malloc(65535);
    if (!tmp) {
      zone_generic_rdata_error(ctx, type_src, buf, "Out of memory");
      return -1;
    }
    size_t glen = 0;
    const char *gwhy = dns_generic_rdata_parse(rec->type_code, rec->rdata, rec->rdata_count, tmp, 65535, &glen);
    if (gwhy) {
      free(tmp);
      zone_generic_rdata_error(ctx, type_src, buf, gwhy);
      return -1;
    }
    rec->generic_len = (uint16_t)glen;
    if (glen > 0) {
      uint8_t *blob = (uint8_t *)arena_alloc(arena, glen);
      if (!blob) { /* review dns_zone_parser.c [7]: not a record with a length and no data */
        free(tmp);
        zone_generic_rdata_error(ctx, type_src, buf, "Out of memory");
        return -1;
      }
      memcpy(blob, tmp, glen);
      rec->generic_data = blob;
    } else {
      rec->generic_data = (uint8_t *)"";
    }
    free(tmp);
    if (rec->type_code == 6 && rec->generic_data && rec->generic_len > 0) {
      if (!zone_generic_soa_to_text(arena, rec)) {
        zone_generic_rdata_error(ctx, type_src, buf, "The SOA RDATA does not hold two names and five numbers");
        return -1;
      }
      if (!explicit_ttl && !*default_ttl_str_io && !*st->last_ttl_io && rec->rdata_count == 7) {
        rec->ttl = rec->rdata[6];
        *default_ttl_str_io = rec->rdata[6];
        rec->ttl_value = parse_ttl_value(rec->ttl);
        /* this record was counted as one without a TTL clue when the TTL was decided above (no explicit TTL, so ttl_val_known was false and
         * rec->ttl empty): the MINIMUM supplies the TTL now, as for a text SOA (zone-parse-io#1) */
        if (ctx && ctx->no_ttl_count > 0) ctx->no_ttl_count--;
      }
    }
    if (zone_text_rdata_check(rec, ctx, type_src - buf) != 0) return -1;   /* (for "\#": BIND's check-svcb only) */
  } else if (rec->type) {
    if (rec->type_code == 5 || rec->type_code == 12 || rec->type_code == 2 ||
        rec->type_code == 39 || rec->type_code == 23 || 
        (rec->type_code >= 3 && rec->type_code <= 4) || 
        (rec->type_code >= 7 && rec->type_code <= 9) ||
        rec->type_code == 30 /* NXT: rdata[0] = Next Domain Name */) {
      if (rec->rdata_count > 0)
        rec->rdata[0] = expand_domain_name(rec->rdata[0], *origin_io, arena);
    } else if (rec->type_code == 38) { // A6 (RFC 2874): prefix name は rdata[2]
      // prefix_len (rdata[0]) > 0 のときのみ rdata[2] にプレフィックス名が存在する
      if (rec->rdata_count >= 2) {
        uint8_t a6_plen = 0;
        if (parse_u8(rec->rdata[0], &a6_plen) && a6_plen > 0) { /* strict: atoi() took "12x" and wrapped 300 to 44 */
          const int a6_name = a6_plen < 128 ? 2 : 1;   /* the address suffix is there unless the prefix is 128 (RFC 2874 section 3.1.1) */
          if (rec->rdata_count > a6_name) rec->rdata[a6_name] = expand_domain_name(rec->rdata[a6_name], *origin_io, arena);
        }
      }
    } else if (rec->type_code == 6) {
      if (rec->rdata_count > 0)
        rec->rdata[0] = expand_domain_name(rec->rdata[0], *origin_io, arena);
      if (rec->rdata_count > 1)
        rec->rdata[1] = expand_domain_name(rec->rdata[1], *origin_io, arena);
    } else if (rec->type_code == 15) {
      if (rec->rdata_count > 1)
        rec->rdata[1] = expand_domain_name(rec->rdata[1], *origin_io, arena);
    } else if (rec->type_code == 33) {
      if (rec->rdata_count > 3)
        rec->rdata[3] = expand_domain_name(rec->rdata[3], *origin_io, arena);
    } else if (rec->type_code == 35) { // NAPTR
      if (rec->rdata_count > 5)
        rec->rdata[5] = expand_domain_name(rec->rdata[5], *origin_io, arena);
    } else if (rec->type_code == 14 || rec->type_code == 17) {
      if (rec->rdata_count > 0)
        rec->rdata[0] = expand_domain_name(rec->rdata[0], *origin_io, arena);
      if (rec->rdata_count > 1)
        rec->rdata[1] = expand_domain_name(rec->rdata[1], *origin_io, arena);
    } else if (rec->type_code == 18 || rec->type_code == 36 || rec->type_code == 21 || rec->type_code == 107) {
      if (rec->rdata_count > 1)
        rec->rdata[1] = expand_domain_name(rec->rdata[1], *origin_io, arena);
    } else if (rec->type_code == 26) {
      if (rec->rdata_count > 1)
        rec->rdata[1] = expand_domain_name(rec->rdata[1], *origin_io, arena);
      if (rec->rdata_count > 2)
        rec->rdata[2] = expand_domain_name(rec->rdata[2], *origin_io, arena);
    } else if (rec->type_code == 45) { // IPSECKEY
      uint8_t gw_type;
      if (rec->rdata_count > 3 && parse_u8(rec->rdata[1], &gw_type) && gw_type == 3) {
        rec->rdata[3] = expand_domain_name(rec->rdata[3], *origin_io, arena);
      }
    } else if (rec->type_code == 260) { // AMTRELAY
      uint8_t gw_type;
      if (rec->rdata_count > 3 && parse_u8(rec->rdata[2], &gw_type) && gw_type == 3) {
        rec->rdata[3] = expand_domain_name(rec->rdata[3], *origin_io, arena);
      }
    } else if (rec->type_code == 55) { // HIP
      /* RFC 8005 s5: rdata[2] is the public key (one base64 token); the tokens after it are the Rendezvous Servers, dotted or not
       * (D17: the old test "contains a dot" left a relative name such as "rvs" unexpanded) */
      for (int i = 3; i < rec->rdata_count; i++)
        rec->rdata[i] = expand_domain_name(rec->rdata[i], *origin_io, arena);
    } else if (rec->type_code == 64 || rec->type_code == 65) { // SVCB / HTTPS
      if (rec->rdata_count > 1) {
        if (strcmp(rec->rdata[1], ".") != 0) {
          rec->rdata[1] = expand_domain_name(rec->rdata[1], *origin_io, arena);
        }
      }
    } else if (rec->type_code == 24 || rec->type_code == 46) { // SIG, RRSIG: Signer's Name
      if (rec->rdata_count > 7)
        rec->rdata[7] = expand_domain_name(rec->rdata[7], *origin_io, arena);
    } else if (rec->type_code == 47) { // NSEC: Next Domain Name
      if (rec->rdata_count > 0)
        rec->rdata[0] = expand_domain_name(rec->rdata[0], *origin_io, arena);
    } else if (rec->type_code == 66) { // DSYNC: Target
      if (rec->rdata_count > 3)
        rec->rdata[3] = expand_domain_name(rec->rdata[3], *origin_io, arena);
    } else if (rec->type_code == 58) { // TALINK: prev + next
      if (rec->rdata_count > 0)
        rec->rdata[0] = expand_domain_name(rec->rdata[0], *origin_io, arena);
      if (rec->rdata_count > 1)
        rec->rdata[1] = expand_domain_name(rec->rdata[1], *origin_io, arena);
    }

    // Validate domain name length in RDATA
    /* review dns_zone_parser.c [7]: expand_domain_name() gives NULL when the arena is full; a record with a NULL field fails the load here
     * instead of reaching the code below (and the serializer) */
    for (int j = 0; j < rec->rdata_count; j++) {
      if (!rec->rdata[j]) {
        if (ctx && ctx->err_out) {
          ctx->err_out->error_message = "Out of memory expanding a domain name";
          ctx->err_out->error_offset = rec->type ? (size_t)(type_src - buf) : 0;
          ctx->err_out->token_length = rec->type ? strlen(rec->type) : 0;
        }
        return -1;
      }
    }
    for (int j = 0; j < rec->rdata_count; j++) {
      bool is_domain_field = zone_rdata_name_field(rec->type_code, j) &&
                             !((rec->type_code == 64 || rec->type_code == 65) && strcmp(rec->rdata[1], ".") == 0);   /* (SVCB / HTTPS ".": no target) */
      if (is_domain_field && rec->rdata[j]) {
        if (!validate_domain_name_length(rec->rdata[j], ctx ? ctx->err_out : NULL, rdata_src[j], buf)) {
          return -1;
        }
      }
    }
    const int fixed_fields = zone_rdata_fixed_fields(rec->type_code);
    if (fixed_fields > 0 && rec->rdata_count > fixed_fields) {
      if (ctx && ctx->err_out) {
        snprintf(ctx->err_out->detail, sizeof(ctx->err_out->detail), "extra input text: the RDATA of %s has %d field%s, this one has %d",
                 rec->type, fixed_fields, fixed_fields == 1 ? "" : "s", rec->rdata_count);
        ctx->err_out->error_message = ctx->err_out->detail;
        ctx->err_out->error_offset = (size_t)(rdata_src[fixed_fields] - buf);
        ctx->err_out->token_length = strlen(rdata_src[fixed_fields]);
      }
      return -1;
    }
    /* A quoted string only where the type takes a <character-string> (RFC 1035 5.1: a name, a number or an address is a plain token):
     * BIND refuses "x CNAME \"a\"", "x MX 10 \"a\"", "x MX \"10\" a", "x A \"192.0.2.1\"" (unexpected token / not a valid number), and
     * here the quotes were cut off and the field read as if bare.  (SVCB / HTTPS take quoted values, as BIND does.) */
    for (int j = 0; j < rec->rdata_count && rdata_first + j < field_idx; j++) {
      if (field_quoted[rdata_first + j] && !zone_rdata_quoted_ok(rec->type_code, j)) {
        if (ctx && ctx->err_out) {
          snprintf(ctx->err_out->detail, sizeof(ctx->err_out->detail),
                   "a quoted string where %s takes a name, a number or another plain token (field %d; BIND: unexpected token)", rec->type, j + 1);
          ctx->err_out->error_message = ctx->err_out->detail;
          ctx->err_out->error_offset = (size_t)(rdata_src[j] - buf);
          ctx->err_out->token_length = strlen(rdata_src[j]);
        }
        return -1;
      }
    }
    /* URI: the target is a quoted string (RFC 7553 4.4: "the Target is ... in double quotes"); BIND 9.20 fromtext_uri() refuses a bare token (syntax error) */
    if (rec->type_code == 256 && rec->rdata_count == 3 && rdata_first + 2 < field_idx && !field_quoted[rdata_first + 2]) {
      if (ctx && ctx->err_out) {
        ctx->err_out->error_message = "URI target is not a quoted string (RFC 7553 4.4; BIND: syntax error)";
        ctx->err_out->error_offset = (size_t)(rdata_src[2] - buf);
        ctx->err_out->token_length = strlen(rdata_src[2]);
      }
      return -1;
    }
    /* RRSIG: the Signer's Name has at most as many labels as the Labels field counts in the owner (RFC 4035 5.3.1: the signer is the zone
     * of the RRset and "the number of labels in the RRset owner name MUST be greater than or equal to the value in the RRSIG RR's Labels
     * field"; RFC 4034 3.1.3).  BIND 9.20 refuses more ("out of range", rrsig_46.c); SIG (RFC 2535) is not held to it, as in BIND */
    if (rec->type_code == 46 && rec->rdata_count > 7) {
      uint8_t labels;
      if (parse_u8(rec->rdata[2], &labels) && dns_name_label_count(rec->rdata[7]) > (int)labels) {
        if (ctx && ctx->err_out) {
          ctx->err_out->error_message = "RRSIG signer has more labels than the Labels field (RFC 4035 5.3.1; BIND: out of range)";
          ctx->err_out->error_offset = (size_t)(rdata_src[7] - buf);
          ctx->err_out->token_length = strlen(rdata_src[7]);
        }
        return -1;
      }
    }
    /* AMTRELAY: the relay field is REQUIRED, and "." for relay type 0 (RFC 8777 4.3.1: "If the relay type field is 0, the relay field MUST
     * be "."").  "10 0 0" and "10 0 0 a" loaded as a relay of type 0; BIND: unexpected end of input / syntax error */
    if (rec->type_code == 260) {
      uint8_t rtype;
      const char *why = NULL;
      if (rec->rdata_count < 4) why = "AMTRELAY needs four fields: precedence, D-bit, type and relay (\".\" for type 0; RFC 8777 4.3.1)";
      else if (parse_u8(rec->rdata[2], &rtype) && rtype == 0 && strcmp(rec->rdata[3], ".") != 0)
        why = "AMTRELAY of relay type 0 has the relay \".\" (RFC 8777 4.3.1)";
      if (why) {
        if (ctx && ctx->err_out) {
          ctx->err_out->error_message = why;
          ctx->err_out->error_offset = (size_t)(type_src - buf);
          ctx->err_out->token_length = strlen(rec->type);
        }
        return -1;
      }
    }

    if (rec->type_code == 22) { // NSAP
      /* RFC 1706 §5: the RDATA is "0x" followed by the address in hex digits; "." may be put between digits for readability.  The
       * text after the prefix must be hex digits and dots, an even number of digits: "0.x47..." failed the prefix check, its dots were
       * taken out and hex_decode() skipped the 'x', which shifted the address by a nibble, and an odd last digit was dropped (found by
       * fuzz_zone_text, 0.6.2).  The prefix itself stays optional (BIND requires it): the database rows karidns-zone wrote before 0.6.2
       * hold the bare digits, and the writers (dns_zone_text.c, dns_zone_rows.c) put it in front now. */
      const char *raw = rec->rdata_count == 1 ? rec->rdata[0] : NULL;
      if (raw && raw[0] == '0' && (raw[1] == 'x' || raw[1] == 'X')) raw += 2;
      size_t digits = 0;
      bool ok = raw != NULL;
      for (const char *p = ok ? raw : ""; ok && *p; p++) {
        if (isxdigit((unsigned char)*p)) digits++;
        else if (*p != '.') ok = false;
      }
      if (!ok || digits == 0 || digits % 2 != 0) {
        if (ctx && ctx->err_out) {
          ctx->err_out->error_message = "NSAP record requires 0x and an even number of hex digits ('.' between them for readability; RFC 1706 section 5)";
          ctx->err_out->error_offset = type_src - buf;
          ctx->err_out->token_length = strlen(rec->type);
        }
        return -1;
      }
      char *clean = arena_alloc(arena, digits + 1);
      if (!clean) return -1;
      size_t c_idx = 0;
      for (const char *p = raw; *p; p++)
        if (*p != '.') clean[c_idx++] = *p;   // ドットを除去
      clean[c_idx] = '\0';
      rec->rdata[0] = clean; // 正規化された純粋なHex文字列に置き換え
    } else if (rec->type_code == 1) { // A
        if (rec->rdata_count != 1) {
            if (ctx && ctx->err_out) {
                ctx->err_out->error_message = "A record requires exactly 1 parameter";
                ctx->err_out->error_offset = type_src - buf;
                ctx->err_out->token_length = strlen(rec->type);
            }
            return -1;
        }
        struct in_addr tmp;
        if (inet_pton(AF_INET, rec->rdata[0], &tmp) != 1) {
            if (ctx && ctx->err_out) {
                ctx->err_out->error_message = "invalid IPv4 address literal in A record";
                ctx->err_out->error_offset = type_src - buf;
                ctx->err_out->token_length = strlen(rec->type);
            }
            return -1;
        }
    } else if (rec->type_code == 28) { // AAAA
        if (rec->rdata_count != 1) {
            if (ctx && ctx->err_out) {
                ctx->err_out->error_message = "AAAA record requires exactly 1 parameter";
                ctx->err_out->error_offset = type_src - buf;
                ctx->err_out->token_length = strlen(rec->type);
            }
            return -1;
        }
        struct in6_addr tmp;
        if (inet_pton(AF_INET6, rec->rdata[0], &tmp) != 1) {
            if (ctx && ctx->err_out) {
                ctx->err_out->error_message = "invalid IPv6 address literal in AAAA record";
                ctx->err_out->error_offset = type_src - buf;
                ctx->err_out->token_length = strlen(rec->type);
            }
            return -1;
        }
    } else if (rec->type_code == 13) { // HINFO: CPU and OS (RFC 1035 3.3.2); a third string was dropped without a word
        if (rec->rdata_count != 2) {
            if (ctx && ctx->err_out) {
                ctx->err_out->error_message = "HINFO requires exactly 2 parameters (RFC 1035 3.3.2)";
                ctx->err_out->error_offset = type_src - buf;
                ctx->err_out->token_length = strlen(rec->type);
            }
            return -1;
        }
    } else if (rec->type_code == 19) { // X25
        if (rec->rdata_count != 1) {
            if (ctx && ctx->err_out) {
                ctx->err_out->error_message = "X25 requires exactly 1 parameter";
                ctx->err_out->error_offset = type_src - buf;
                ctx->err_out->token_length = strlen(rec->type);
            }
            return -1;
        }
    } else if (rec->type_code == 20) { // ISDN
        if (rec->rdata_count < 1 || rec->rdata_count > 2) {
            if (ctx && ctx->err_out) {
                ctx->err_out->error_message = "ISDN requires 1 or 2 parameters";
                ctx->err_out->error_offset = type_src - buf;
                ctx->err_out->token_length = strlen(rec->type);
            }
            return -1;
        }
    } else if (rec->type_code == 27) { // GPOS
        if (rec->rdata_count != 3) {
            if (ctx && ctx->err_out) {
                ctx->err_out->error_message = "GPOS requires exactly 3 parameters";
                ctx->err_out->error_offset = type_src - buf;
                ctx->err_out->token_length = strlen(rec->type);
            }
            return -1;
        }
    }
    /* 0.7: the structure of the RDATA (dns_rdata_structure_check(): a DS digest, an SSHFP fingerprint, TLSA data of the wrong size
     * for its known type, a CAA tag, ...), the rule "\#", a tinydns ':' line and the wire are held to, at the record's line */
    if (zone_text_rdata_check(rec, ctx, type_src - buf) != 0) return -1;
  }
  if (p < end)
    goto STATE_START_LINE;
DONE:
  if (finalize) {
    for (size_t i = 0; i < arena->count; i++) {
      long_work_step();
      dns_record_preparse_cache(arena, &arena->records[i]);
    }
  }
  return arena->count;
}

/* Every parse error of the zone text says its line: the line the record being read starts on, in the file being parsed (an $INCLUDE file: its own line, set by the call that
 * parsed it first; the lines of a $GENERATE statement: the statement's).  parse_error_t.error_offset stays. */
static int parse_zone_buffer(char *buf, size_t size, zone_arena_t *arena, parse_context_t *ctx,
                             const zone_parse_state_t *st, bool finalize) {
  const uint16_t outer = arena ? arena->read_file : 0;
  for (int f = 0; arena && f < arena->file_buf_count; f++)
    if (arena->file_bufs[f] == buf) arena->read_file = (uint16_t)f;      /* (the lines a $GENERATE makes are of the file of the statement) */
  const int rc = parse_zone_buffer_run(buf, size, arena, ctx, st, finalize);
  if (arena) {
    arena->read_file = outer;
    arena->read_line = 0;
  }
  if (rc < 0 && ctx && ctx->err_out && ctx->err_out->error_message && ctx->err_out->error_line == 0) ctx->err_out->error_line = ctx->cur_line;
  return rc;
}

void zone_arena_init(zone_arena_t *arena) {
  if (!arena) return;
  memset(arena, 0, sizeof(*arena));
}
/* `cap` records become `new_cap`, the new ones zero.  NULL: no memory, the old ones stay.  Some hundred megabytes for a big zone, mostly pages that are touched for the first time: in steps */
dns_record_t *dns_records_grow(dns_record_t *old, size_t cap, size_t new_cap) {
  if (new_cap > SIZE_MAX / sizeof(*old)) return NULL;
  const size_t have = cap * sizeof(*old), size = new_cap * sizeof(*old);
  const bool steps = t_long_work && size > LONG_WORK_COPY;
  uint8_t *const p = steps ? malloc(size) : realloc(old, size);
  if (!p) return NULL;
  if (steps) {
    long_work_copy(p, old, have);
    free(old);
  }
  long_work_fill(p + have, 0, size - have);
  return (dns_record_t *)(void *)p;
}

int zone_arena_add_file(zone_arena_t *arena, char *buf, char *display, char *path) {
  if (arena->file_buf_count >= ZONE_ARENA_MAX_FILES) return -1;
  if (arena->file_buf_count >= arena->file_buf_cap) {
    /* 1 ファイルのゾーンが大半なので 1 から倍に伸ばす (固定 32 個分を全ゾーンに持たない) */
    int cap = arena->file_buf_cap ? arena->file_buf_cap * 2 : 1;
    if (cap > ZONE_ARENA_MAX_FILES) cap = ZONE_ARENA_MAX_FILES;
    char **b = realloc(arena->file_bufs, (size_t)cap * sizeof(*b));
    if (!b) return -1;
    arena->file_bufs = b;
    char **d = realloc(arena->display_bufs, (size_t)cap * sizeof(*d));
    if (!d) return -1;
    arena->display_bufs = d;
    char **p = realloc(arena->file_paths, (size_t)cap * sizeof(*p));
    if (!p) return -1;
    arena->file_paths = p;
    arena->file_buf_cap = cap;
  }
  arena->file_bufs[arena->file_buf_count] = buf;
  arena->display_bufs[arena->file_buf_count] = display;
  arena->file_paths[arena->file_buf_count] = path;
  arena->file_buf_count++;
  return 0;
}

void zone_arena_free_include_buffers(zone_arena_t *arena) {
  for (int i = 0; i < arena->file_buf_count; i++) {
    free(arena->file_bufs[i]);
    free(arena->display_bufs[i]);
    free(arena->file_paths[i]);
  }
  free(arena->file_bufs);
  free(arena->display_bufs);
  free(arena->file_paths);
  arena->file_bufs = NULL;
  arena->display_bufs = NULL;
  arena->file_paths = NULL;
  arena->file_buf_count = 0;
  arena->file_buf_cap = 0;
}

void free_ecs_tags_array(ecs_tag_def_t *tags, int count) {
  if (!tags) return;
  for (int i = 0; i < count; i++) {
    if (tags[i].tag) free(tags[i].tag);
    if (tags[i].cidrs) {
      for (int j = 0; j < tags[i].cidr_count; j++) {
        if (tags[i].cidrs[j].cidr) free(tags[i].cidrs[j].cidr);
      }
      free(tags[i].cidrs);
    }
  }
  free(tags);
}

ecs_tag_def_t *clone_ecs_tags_array(const ecs_tag_def_t *src, int count) {
  if (!src || count <= 0) return NULL;
  ecs_tag_def_t *dst = calloc(count, sizeof(ecs_tag_def_t));
  if (!dst) return NULL;
  /* review dns_zone_parser.c [7]: an allocation that fails gives NULL (and frees the part made), not a copy with holes */
  for (int i = 0; i < count; i++) {
    dst[i].tag = src[i].tag ? strdup(src[i].tag) : NULL;
    if (src[i].tag && !dst[i].tag) goto fail;
    if (src[i].cidr_count > 0 && src[i].cidrs) {
      dst[i].cidrs = calloc(src[i].cidr_count, sizeof(ecs_cidr_entry_t));
      if (!dst[i].cidrs) goto fail;
      dst[i].cidr_count = src[i].cidr_count;
      for (int j = 0; j < src[i].cidr_count; j++) {
        dst[i].cidrs[j].cidr = src[i].cidrs[j].cidr ? strdup(src[i].cidrs[j].cidr) : NULL;
        if (src[i].cidrs[j].cidr && !dst[i].cidrs[j].cidr) goto fail;
        dst[i].cidrs[j].parsed = src[i].cidrs[j].parsed;
      }
    }
  }
  return dst;
fail:
  free_ecs_tags_array(dst, count);
  return NULL;
}

void zone_arena_free_builder(zone_arena_t *arena) {
  free(arena->records);
  long_work_big_step();
  arena->records = NULL;
  arena->count = 0;
  arena->records_cap = 0;
  for (int i = 0; i < arena->data_pool_count; i++) {
    long_work_big_step();
    free(arena->data_pools[i]);
  }
  free(arena->data_pools);
  arena->data_pools = NULL;
  arena->data_pool_count = 0;
  arena->data_pool_cap = 0;
  arena->pool_bytes = 0;
  arena->current_pool_cap = 0;
  arena->current_pool_idx = 0;
  free(arena->hash_table);
  arena->hash_table = NULL;
  arena->hash_size = 0;
  zone_arena_free_sorted_indexes(arena);
  free(arena->locations);
  arena->locations = NULL;
  arena->location_count = 0;
  free_ecs_tags_array(arena->bind_location_tags, arena->bind_location_tag_count);
  arena->bind_location_tags = NULL;
  arena->bind_location_tag_count = 0;
  free_ecs_tags_array(arena->bind_ecs_tags, arena->bind_ecs_tag_count);
  arena->bind_ecs_tags = NULL;
  arena->bind_ecs_tag_count = 0;
  if (arena->bind_ecs_trusted_resolvers) {
    for (int i = 0; i < arena->bind_ecs_trusted_resolver_count; i++) {
      free(arena->bind_ecs_trusted_resolvers[i]);
    }
    free(arena->bind_ecs_trusted_resolvers);
    arena->bind_ecs_trusted_resolvers = NULL;
    arena->bind_ecs_trusted_resolver_count = 0;
  }
  if (arena->bind_ecs_trusted_resolvers_parsed) {
    free(arena->bind_ecs_trusted_resolvers_parsed);
    arena->bind_ecs_trusted_resolvers_parsed = NULL;
  }
  zone_arena_free_include_buffers(arena);
}

void zone_arena_destroy(zone_arena_t *arena) {
  free(arena->image);
  arena->image = NULL;
  zone_arena_free_builder(arena);
  free(arena->glue);
  arena->glue = NULL;
  arena->rcache_ok = false;
  atomic_store_explicit(&arena->generation, 0, memory_order_relaxed);
}

zone_version_t zone_version_empty;

zone_version_t *zone_version_new_ext(struct zone_image_s *image, size_t image_bytes, void (*image_free)(void *ref), void *ref) {
  zone_version_t *v = calloc(1, sizeof(*v));
  if (!v) return NULL;
  v->image = image;
  v->heap = true;
  v->image_free = image_free;
  v->image_ref = ref;
  v->bytes = dns_alloc_size(v, sizeof(*v)) + image_bytes;
  return v;
}

void zone_version_free(zone_version_t *v) {
  if (!v || !v->heap) return;
  if (v->image_free) v->image_free(v->image_ref);
  else free(v->image);
  free(v->glue);
  free(v);
}

uint32_t calc_fnv1a_str(const char *str) {
  uint32_t hash = 2166136261u;
  for (const char *p = str; *p; p++) {
    uint8_t c = *p;
    if (c >= 'A' && c <= 'Z')
      c |= 0x20;
    hash ^= c;
    hash *= 16777619u;
  }
  return hash;
}
uint32_t calc_fnv1a_strn(const char *str, size_t len) {
  uint32_t hash = 2166136261u;
  for (size_t i = 0; i < len; i++) {
    uint8_t c = (uint8_t)str[i];
    if (c >= 'A' && c <= 'Z')
      c |= 0x20;
    hash ^= c;
    hash *= 16777619u;
  }
  return hash;
}
/* M6: the hash of the tables that a build of a zone makes and throws away (ttl_group_probe() here, tmp_find() in dns_zone_image.c): SipHash-2-4 with a
 * key that the process draws once, so nobody can choose names that share a slot; with FNV-1a 100,000 such names took minutes.  ASCII letters without case;
 * one unescaped '.' at the end does not count (domain_names_match_ci()).  h: what goes before the text (the hash of another text; 0 = nothing).
 * Two threads that draw the key at once agree on the words of the first to store them; 0 = not drawn yet. */
static _Atomic uint64_t g_build_key[2];

static uint64_t build_key_word(int i) {
  uint64_t w = atomic_load_explicit(&g_build_key[i], memory_order_relaxed);
  if (w == 0) {
    uint64_t n = 0;
#if defined(__linux__)
    if (getrandom(&n, sizeof(n), 0) != (ssize_t)sizeof(n)) n = 0;   /* (dag is also built where the libc has no arc4random) */
#elif !defined(_WIN32)                                              /* (Windows has only dag, which builds no zone) */
    arc4random_buf(&n, sizeof(n));
#endif
    if (n == 0) n = 1;
    w = atomic_compare_exchange_strong_explicit(&g_build_key[i], &w, n, memory_order_relaxed, memory_order_relaxed) ? n : w;
  }
  return w;
}

uint64_t zone_build_hash(const char *s, uint64_t h) {
  const uint64_t key[2] = { build_key_word(0), build_key_word(1) };
  size_t len = dns_name_len_no_root(s, strlen(s)), o = 0;
  uint8_t buf[sizeof(h) + 256];
  do {                                                              /* (a text longer than the buffer: the hash of each part goes before the next) */
    if (h) {
      memcpy(buf, &h, sizeof(h));
      o = sizeof(h);
    }
    const size_t n = len < 256 ? len : 256;
    size_t i = 0;
    for (; n - i >= 8; i += 8) {                                    /* (eight octets at a time: 'A'..'Z' get the bit 0x20) */
      uint64_t w;
      memcpy(&w, s + i, 8);
      const uint64_t low = w & 0x7f7f7f7f7f7f7f7fULL;
      w |= ((low + 0x3f3f3f3f3f3f3f3fULL) & ~(low + 0x2525252525252525ULL) & ~w & 0x8080808080808080ULL) >> 2;
      memcpy(buf + o + i, &w, 8);
    }
    for (; i < n; i++) buf[o + i] = (uint8_t)(s[i] >= 'A' && s[i] <= 'Z' ? s[i] | 0x20 : s[i]);
    h = dns_siphash24(buf, o + n, key);
    s += n;
    len -= n;
  } while (len);
  return h;
}

uint64_t zone_build_hash_data(const void *p, size_t len, uint64_t h) {
  const uint64_t key[2] = { build_key_word(0) ^ h, build_key_word(1) };
  return dns_siphash24(p, len, key);
}

static size_t next_pow2(size_t n) {
  size_t p = 8; /* S4: 小さいゾーンに 1 KiB の表を持たせない (以前は最小 256) */
  while (p < n)
    p <<= 1;
  return p;
}

static int cmp_canonical_name_ptr(const void *a, const void *b) {
  long_work_step();
  const char *s1 = *(const char * const *)a;
  const char *s2 = *(const char * const *)b;
  return compare_canonical_name(s1, s2);
}

void zone_arena_free_sorted_indexes(zone_arena_t *arena) {
  free(arena->nsec_records);
  arena->nsec_records = NULL;
  arena->nsec_count = 0;
  free(arena->nsec3_chains);
  arena->nsec3_chains = NULL;
  arena->nsec3_chain_count = 0;
  free(arena->nsec3_entries);
  arena->nsec3_entries = NULL;
  memset(&arena->nsec3_active, 0, sizeof(arena->nsec3_active));
  free(arena->sorted_unique_names);
  arena->sorted_unique_names = NULL;
  arena->sorted_unique_count = 0;
}

static bool nsec3_wire_params(const dns_record_t *rec, uint8_t *algorithm, uint8_t *flags, uint16_t *iterations, const uint8_t **salt, uint8_t *salt_len, const uint8_t **next_hash, uint8_t *next_hash_len) {
  if (!rec || !rec->generic_data || rec->generic_len < 5) return false;
  const uint8_t *d = rec->generic_data;
  const uint8_t slen = d[4];
  if (5u + slen > rec->generic_len) return false;
  if (rec->type_code == 51 && 5u + slen != rec->generic_len) return false;
  if (rec->type_code == 50) {
    if (5u + slen + 1u > rec->generic_len) return false;
    const uint8_t hlen = d[5u + slen];
    if (hlen == 0 || 5u + slen + 1u + hlen > rec->generic_len) return false;
    if (next_hash) *next_hash = d + 6u + slen;
    if (next_hash_len) *next_hash_len = hlen;
  } else {
    if (next_hash) *next_hash = NULL;
    if (next_hash_len) *next_hash_len = 0;
  }
  if (algorithm) *algorithm = d[0];
  if (flags) *flags = d[1];
  if (iterations) *iterations = (uint16_t)(((uint16_t)d[2] << 8) | d[3]);
  if (salt) *salt = d + 5;
  if (salt_len) *salt_len = slen;
  return true;
}

static void nsec3_hex_fmt(const uint8_t *b, uint8_t n, char *out) {
  static const char hx[] = "0123456789ABCDEF";
  if (n == 0) { out[0] = '-'; out[1] = '\0'; return; }
  for (uint8_t i = 0; i < n; i++) { out[i * 2] = hx[b[i] >> 4]; out[i * 2 + 1] = hx[b[i] & 0x0f]; }
  out[n * 2] = '\0';
}

bool nsec3_rdata_params(const dns_record_t *rec, uint8_t *algorithm, uint16_t *iterations, const char **salt) {
  if (!rec || rec->generic_data || rec->rdata_count < 4 || !rec->rdata[3] ||
      !parse_u8(rec->rdata[0], algorithm) || !parse_u16(rec->rdata[2], iterations))
    return false;
  *salt = rec->rdata[3];
  return true;
}

/* RFC 5155 §3.3: the salt field is "-" when the salt is empty; hex digits compare case-insensitively. */
static int cmp_nsec3_salt(const char *a, const char *b) {
  if (strcmp(a, "-") == 0) a = "";
  if (strcmp(b, "-") == 0) b = "";
  return strcasecmp(a, b);
}

static int cmp_nsec3_params(uint8_t a_alg, uint16_t a_it, const char *a_salt,
                            uint8_t b_alg, uint16_t b_it, const char *b_salt) {
  if (a_alg != b_alg) return a_alg < b_alg ? -1 : 1;
  if (a_it != b_it) return a_it < b_it ? -1 : 1;
  return cmp_nsec3_salt(a_salt, b_salt);
}

static int cmp_nsec3_hash(const char *a, size_t a_len, const char *b, size_t b_len) {
  int c = strncasecmp(a, b, a_len < b_len ? a_len : b_len);
  if (c != 0) return c;
  return a_len < b_len ? -1 : (a_len > b_len ? 1 : 0);
}

static int cmp_nsec3_entry_params(const nsec3_index_entry_t *x, const nsec3_index_entry_t *y) {
  return cmp_nsec3_params(x->algorithm, x->iterations, x->salt, y->algorithm, y->iterations, y->salt);
}

static int cmp_nsec3_entry(const void *a, const void *b) {
  const nsec3_index_entry_t *x = a, *y = b;
  int c = cmp_nsec3_entry_params(x, y);
  if (c == 0) c = cmp_nsec3_hash(x->hash, x->hash_len, y->hash, y->hash_len);
  /* two NSEC3 RRs of one owner (RFC 5155 section 7.1 has one; a zone file can say more): in the order of the zone, as qsort() keeps none and the image has to be the same whatever else is sorted */
  return c != 0 ? c : x->rec < y->rec ? -1 : x->rec > y->rec;
}

/* Fills `e` for an NSEC3 RR that can be indexed: all five fixed RDATA fields (or wire generic_data), and an owner whose first label is
 * base32hex digits only (RFC 4648 §7, at most 63 octets) followed by the zone name. Returns 1 = indexed, 0 = skip, -1 = OOM. */
static int nsec3_index_entry_init(zone_arena_t *arena, dns_record_t *rec, nsec3_index_entry_t *e) {
  if (!rec->name || rec->type_code != 50) return 0;
  if (rec->generic_data) {
    const uint8_t *sb = NULL;
    uint8_t slen = 0;
    if (!nsec3_wire_params(rec, &e->algorithm, NULL, &e->iterations, &sb, &slen, NULL, NULL)) return 0;
    if (arena) {
      char *hex = arena_alloc(arena, slen ? (size_t)slen * 2 + 1 : 2);
      if (!hex) return -1;
      nsec3_hex_fmt(sb, slen, hex);
      e->salt = hex;
    } else {
      e->salt = "-";
    }
  } else {
    if (rec->rdata_count < 5 || !rec->rdata[4] || !nsec3_rdata_params(rec, &e->algorithm, &e->iterations, &e->salt)) return 0;
  }
  const char *dot = strchr(rec->name, '.');
  if (!dot || dot == rec->name || dot - rec->name > 63) return 0;   /* ("HASH." is an owner in the root zone) */
  for (const char *p = rec->name; p < dot; p++) {
    char c = (char)toupper((unsigned char)*p);
    if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'V'))) return 0;
  }
  e->hash = rec->name;
  e->hash_len = (uint8_t)(dot - rec->name);
  e->rec = rec;
  return 1;
}


/* RFC 5155 §7.2: the covering and matching NSEC3 RRs of an answer come from one chain. Group the NSEC3 RRs by
 * (algorithm, iterations, salt) and sort each group in hash order for binary search (R-34). Returns -1 on OOM. */
static int build_nsec3_index(zone_arena_t *arena) {
  size_t n = 0;
  nsec3_index_entry_t tmp;
  for (size_t i = 0; i < arena->count; i++) {
    long_work_step();
    if (nsec3_index_entry_init(NULL, &arena->records[i], &tmp) > 0) n++;
  }
  if (n == 0) return 0;

  nsec3_index_entry_t *entries = malloc(sizeof(*entries) * n);
  if (!entries) return -1;
  size_t k = 0;
  for (size_t i = 0; i < arena->count && k < n; i++) {
    long_work_step();
    int r = nsec3_index_entry_init(arena, &arena->records[i], &entries[k]);
    if (r < 0) { free(entries); return -1; }
    if (r > 0) k++;
  }
  qsort(entries, k, sizeof(*entries), cmp_nsec3_entry);

  size_t chains = 0;
  for (size_t i = 0; i < k; i++)
    if (i == 0 || cmp_nsec3_entry_params(&entries[i - 1], &entries[i]) != 0) chains++;
  nsec3_chain_t *chain = calloc(chains, sizeof(*chain));
  if (!chain) {
    free(entries);
    return -1;
  }
  size_t c = 0;
  for (size_t i = 0; i < k; i++) {
    if (i == 0 || cmp_nsec3_entry_params(&entries[i - 1], &entries[i]) != 0) {
      nsec3_chain_t *ch = &chain[c++];
      ch->algorithm = entries[i].algorithm;
      ch->iterations = entries[i].iterations;
      ch->salt = entries[i].salt;
      ch->entries = &entries[i];
    }
    chain[c - 1].count++;
  }
  arena->nsec3_entries = entries;
  arena->nsec3_chains = chain;
  arena->nsec3_chain_count = chains;
  return 0;
}

static const nsec3_chain_t *zone_find_nsec3_chain_params(const zone_arena_t *arena, uint8_t alg, uint16_t it, const char *salt) {
  if (!arena || !salt) return NULL;
  /* R3-Z1 (review of 2026-12-11): the chains are in the order of cmp_nsec3_params() (build_nsec3_index() sorts the entries by it and cuts them there), so a
   * binary search; one scan for each NSEC3PARAM RR (select_nsec3_params(), the lint) was parameter sets x NSEC3PARAMs */
  size_t lo = 0, hi = arena->nsec3_chain_count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    const nsec3_chain_t *ch = &arena->nsec3_chains[mid];
    int c = cmp_nsec3_params(ch->algorithm, ch->iterations, ch->salt, alg, it, salt);
    if (c == 0) return ch;
    if (c < 0) lo = mid + 1;
    else hi = mid;
  }
  return NULL;
}

const nsec3_chain_t *zone_find_nsec3_chain(const zone_arena_t *arena, const dns_record_t *param) {
  if (!arena || !param) return NULL;
  uint8_t alg;
  uint16_t it;
  if (param->generic_data) {
    const uint8_t *sb = NULL;
    uint8_t slen = 0;
    char hex[512];
    if (!nsec3_wire_params(param, &alg, NULL, &it, &sb, &slen, NULL, NULL)) return NULL;
    nsec3_hex_fmt(sb, slen, hex);
    return zone_find_nsec3_chain_params(arena, alg, it, hex);
  }
  const char *salt;
  if (!nsec3_rdata_params(param, &alg, &it, &salt)) return NULL;
  return zone_find_nsec3_chain_params(arena, alg, it, salt);
}

size_t hex_to_bytes(const char *hex, uint8_t *out, size_t max_out) {
  if (!hex || strcmp(hex, "-") == 0) return 0;
  size_t hlen = strlen(hex);
  if (hlen % 2 != 0 || hlen / 2 > max_out) return (size_t)-1;
  for (size_t i = 0; i < hlen; i += 2) {
    int hi = hex_char_to_val(hex[i]), lo = hex_char_to_val(hex[i + 1]);
    if (hi < 0 || lo < 0) return (size_t)-1;
    out[i / 2] = (uint8_t)((hi << 4) | lo);
  }
  return hlen / 2;
}

/* RFC 5155 §3.1.7: every Next Hashed Owner Name is the owner hash of the following RR in hash order, and the last RR
 * points back to the first, so a complete chain covers every possible hash. */
static bool nsec3_chain_complete(const nsec3_chain_t *ch) {
  const nsec3_index_entry_t *next = ch->entries;
  for (size_t i = ch->count; i-- > 0; ) {
    const nsec3_index_entry_t *const e = &ch->entries[i];
    if (i + 1 < ch->count && cmp_nsec3_hash(e->hash, e->hash_len, e[1].hash, e[1].hash_len) != 0) next = &e[1];   /* (an RR that the zone holds twice has the same next one) */
    const dns_record_t *rec = e->rec;
    char nh_buf[128];
    const char *nh = NULL;
    if (rec->generic_data) {
      const uint8_t *hb = NULL;
      uint8_t hlen = 0;
      if (!nsec3_wire_params(rec, NULL, NULL, NULL, NULL, NULL, &hb, &hlen) || !hb) return false;
      dns_base32hex_encode(hb, hlen, nh_buf, sizeof(nh_buf));
      nh = nh_buf;
    } else {
      nh = rec->rdata[4];
    }
    if (!nh || strlen(nh) != next->hash_len || strncasecmp(nh, next->hash, next->hash_len) != 0) return false;
  }
  return ch->count > 0;
}

/* R-31: choose the NSEC3 parameters of the zone once, when the index is built (not per query). The apex is the owner
 * of the SOA. Usable NSEC3PARAM RRs at the apex: Flags 0 (RFC 5155 §4.1.2 "NSEC3PARAM RRs with a Flags field value
 * other than zero MUST be ignored"), hash algorithm 1 (SHA-1, the only one defined, §11; §7.4 for unknown ones), and
 * a salt of 0-255 octets in hex (§3.1.5, §3.2), and at most ZONE_MAX_NSEC3_ITERATIONS iterations (RFC 9276 §3.2: the
 * zone loads, as in BIND 9.20, but a query never hashes a name more often than that; without another usable NSEC3PARAM
 * the zone gets the proofs of a zone whose NSEC3PARAM RRs are all ignored). With several of them the server "must
 * choose one" (§7.3): the first in record order whose chain is complete, else the first whose chain is indexed, else the
 * first usable one. */
static void select_nsec3_params(zone_arena_t *arena) {
  const char *apex = NULL;
  for (size_t i = 0; i < arena->count && !apex; i++)
    if (arena->records[i].name && arena->records[i].type_code == 6) apex = arena->records[i].name;
  if (!apex) return;

  size_t seen = 0, usable = 0;
  int best_rank = 0; // 3 = complete chain, 2 = indexed chain, 1 = usable without NSEC3 RRs
  for (size_t i = 0; i < arena->count; i++) {
    long_work_step();
    const dns_record_t *rec = &arena->records[i];
    if (rec->type_code != 51 || !rec->name || !domain_names_match_ci(rec->name, apex)) continue;
    seen++;
    uint8_t alg, flags;
    uint16_t it;
    nsec3_params_t p;
    memset(&p, 0, sizeof(p));
    char salt_hex[512];
    const char *salt_text = NULL;
    size_t salt_len = 0;
    if (rec->generic_data) {
      const uint8_t *sb = NULL;
      uint8_t sl = 0;
      if (!nsec3_wire_params(rec, &alg, &flags, &it, &sb, &sl, NULL, NULL) || flags != 0 || alg != 1) continue;
      if (sl) memcpy(p.salt, sb, sl);
      salt_len = sl;
      nsec3_hex_fmt(sb, sl, salt_hex);
      salt_text = salt_hex;
    } else {
      if (!nsec3_rdata_params(rec, &alg, &it, &salt_text) || !parse_u8(rec->rdata[1], &flags) || flags != 0 || alg != 1)
        continue;
      salt_len = hex_to_bytes(salt_text, p.salt, sizeof(p.salt));
      if (salt_len == (size_t)-1) continue;
    }
    if (it > ZONE_MAX_NSEC3_ITERATIONS) {
      /* log only: the lint reports zone.nsec3param.iterations-high */
      syslog(LOG_WARNING, "[Zone] %s: NSEC3PARAM 1 0 %u is not used for denial of existence: more than %u iterations "
             "(RFC 9276 s3.2)", apex, (unsigned)it, ZONE_MAX_NSEC3_ITERATIONS);
      continue;
    }
    usable++;
    p.param = rec;
    p.chain = zone_find_nsec3_chain_params(arena, alg, it, salt_text);
    p.algorithm = alg;
    p.iterations = it;
    p.salt_len = (uint8_t)salt_len;
    int rank = !p.chain ? 1 : (nsec3_chain_complete(p.chain) ? 3 : 2);
    if (rank > best_rank) {
      best_rank = rank;
      arena->nsec3_active = p;
    }
  }
  if (seen == 0) return;
  const nsec3_params_t *a = &arena->nsec3_active;
  if (!a->param) {
    /* log only: the lint reports zone.nsec3param.unusable */
    syslog(LOG_NOTICE, "[Zone] %s: none of the %zu NSEC3PARAM RRs is usable (Flags 0, algorithm 1, salt of at most "
           "255 octets, at most %u iterations; RFC 5155 s4.1.2, RFC 9276 s3.2); NSEC3 is not used for denial of existence",
           apex, seen, ZONE_MAX_NSEC3_ITERATIONS);
  } else if (usable > 1 || best_rank < 3) {
    char sbuf[512];
    nsec3_hex_fmt(a->salt, a->salt_len, sbuf);
    /* log only: which NSEC3PARAM the server uses; the lint reports zone.nsec3.chain-missing and zone.nsec3.chain-orphan */
    syslog(LOG_NOTICE, "[Zone] %s: using NSEC3PARAM 1 0 %u %s (%zu usable of %zu; chain %s)", apex, a->iterations,
           sbuf, usable, seen,
           best_rank == 3 ? "complete" : (best_rank == 2 ? "INCOMPLETE" : "MISSING"));
  }
}

/* [T9] RFC 2181 s5.2: same owner+type RRset TTLs normalized to minimum.
 * B8t-2: only among RRs of the same visibility (dns_record_same_visibility()): an RR that only some clients see (tinydns location or
 * time stamp, $LOCATION / $ECS-SUBNET tag) keeps the TTL it was written with, also when an unrestricted RR of the same name and
 * type exists (tinydns serves each record with its own TTL).  A zone without such RRs is unchanged.
 * RFC 4035 s2.2: RRSIG TTL aligned to the covered RRset (post phase-1) TTL. */
/* R3-Z1 (review of 2026-12-11): the RRsets are found through a table of their own, keyed by owner + type (+ visibility), not by walking the
 * name's hash chain once per RRset: all records of an owner share one chain, so N RRsets (or N visibility classes, or N RRSIGs of one owner)
 * cost N^2 string compares.  Open addressing; the slot holds the index of the first (lowest) record of the group, as records are added in
 * order.  `tab` has a power-of-two size above twice the record count, so a probe always ends.  find (add < 0) or find-or-add (add = index). */
static int ttl_group_probe(int *tab, size_t mask, const zone_arena_t *arena, const char *name, uint16_t type, const dns_record_t *vis, int add) {
  uint64_t h = 0;
  if (vis) {                                                        /* (each part goes through the keyed hash: all of them can come from a transfer) */
    h = (uint64_t)(uint8_t)vis->tinydns_loc[0] | (uint64_t)(uint8_t)vis->tinydns_loc[1] << 8 | (uint64_t)(vis->tinydns_ttl_countdown ? 1 : 0) << 16;
    if (vis->tinydns_ttd) h = zone_build_hash("", h) ^ (uint64_t)vis->tinydns_ttd;
    if (vis->bind_location_tag) h = zone_build_hash(vis->bind_location_tag, h) ^ 1u;
    if (vis->ecs_subnet_tag) h = zone_build_hash(vis->ecs_subnet_tag, h) ^ 2u;
  }
  h = zone_build_hash(name, h) ^ type;                              /* (the types of one name are slots next to each other) */
  for (size_t s = h & mask;; s = (s + 1) & mask) {
    int e = tab[s];
    if (e < 0) {
      if (add >= 0) tab[s] = add;
      return add;
    }
    const dns_record_t *o = &arena->records[e];
    if (o->type_code == type && strcasecmp(o->name, name) == 0 && (!vis || dns_record_same_visibility(o, vis))) return e;
  }
}

static void harmonize_rrset_ttls(zone_arena_t *arena) {
  if (!arena->hash_table || arena->hash_size == 0 || arena->count == 0) return;

  size_t tab_size = next_pow2(arena->count * 2), tab_mask = tab_size - 1;
  int *tab = malloc(sizeof(int) * tab_size);
  int *rep = malloc(sizeof(int) * arena->count);               /* first record of the group of record i, -1 = not in a group */
  uint32_t *gmin = malloc(sizeof(uint32_t) * arena->count);    /* the lowest TTL of the group, at the index of its first record */
  if (!tab || !rep || !gmin) { /* OOM: skip normalization safely (the load goes on with the TTLs as written) */
    /* log only: what the server serves is not normalized (RFC 2181 s5.2), and nothing else says so */
    syslog(LOG_ERR, "[Zone] harmonize_rrset_ttls: out of memory for %zu records: the TTLs of the RRsets are not normalized", arena->count);
    free(tab);
    free(rep);
    free(gmin);
    return;
  }

  /* Phase 1: Non-RRSIG records - group by owner+type+visibility, normalize to min TTL */
  size_t nrrsig = 0;
  long_work_fill(tab, 0xff, tab_size * sizeof(*tab));      /* (-1) */
  for (size_t i = 0; i < arena->count; i++) {
    long_work_step();
    dns_record_t *ri = &arena->records[i];
    if (!ri->name || ri->type_code == 46) {
      rep[i] = -1;
      if (ri->name) nrrsig++;
      continue;
    }
    int g = ttl_group_probe(tab, tab_mask, arena, ri->name, ri->type_code, ri, (int)i);
    rep[i] = g;
    if ((size_t)g == i || ri->ttl_value < gmin[g]) gmin[g] = ri->ttl_value;
  }
  for (size_t i = 0; i < arena->count; i++) {
    long_work_step();
    if (rep[i] < 0) continue;
    dns_record_t *ri = &arena->records[i];
    uint32_t min_ttl = gmin[rep[i]];
    if ((size_t)rep[i] == i && ri->ttl_value != min_ttl) {   /* (once for the group, at its first record) */
      /* log only: the lint reports zone.ttl.inconsistent */
      syslog(LOG_WARNING, "[Zone] RRset '%s' type %u: inconsistent TTLs normalized to %u (RFC 2181 s5.2)",
             ri->name, ri->type_code, min_ttl);
    }
    ri->ttl_value = min_ttl;
  }
  free(rep);
  free(gmin);

  /* Phase 2: RRSIG records - align TTL to the covered RRset's (normalized) TTL.  The RRset is the first record of the owner and the covered
   * type, whatever its visibility.  A zone without RRSIGs (most are) needs no table. */
  for (size_t i = 0; nrrsig && i < tab_size; i++)
    tab[i] = -1;
  for (size_t i = 0; nrrsig && i < arena->count; i++) {
    long_work_step();
    const dns_record_t *ri = &arena->records[i];
    if (ri->name) (void)ttl_group_probe(tab, tab_mask, arena, ri->name, ri->type_code, NULL, (int)i);
  }
  for (size_t i = 0; nrrsig && i < arena->count; i++) {
    long_work_step();
    dns_record_t *ri = &arena->records[i];
    if (!ri->name || ri->type_code != 46) continue;

    uint16_t covered = 0;
    if (ri->generic_data) {              /* TYPE46 \# ... (RFC 3597 5) */
      if (ri->generic_len >= 2) covered = (uint16_t)((ri->generic_data[0] << 8) | ri->generic_data[1]);
    } else if (ri->is_cached) {
      covered = ri->cache.rrsig.type_covered;
    } else if (ri->rdata_count >= 1 && ri->rdata[0]) {
      covered = (uint16_t)get_type_code(ri->rdata[0]);
    }
    if (covered == 0) continue; /* unknown covered type: skip */

    int j = ttl_group_probe(tab, tab_mask, arena, ri->name, covered, NULL, -1);
    if (j < 0) continue;
    const dns_record_t *rj = &arena->records[j];
    if (ri->ttl_value != rj->ttl_value) {
      /* log only: what the server does at load time; karicheck does not report it */
      syslog(LOG_WARNING, "[Zone] RRSIG covering type %u at '%s': TTL %u adjusted to %u (RFC 4035 s2.2)",
             covered, ri->name, ri->ttl_value, rj->ttl_value);
    }
    ri->ttl_value = rj->ttl_value;
  }

  free(tab);

  /* Sync the string ttl field to ttl_value for tools that re-export zone text */
  for (size_t i = 0; i < arena->count; i++) {
    long_work_step();
    dns_record_t *rec = &arena->records[i];
    if (!rec->name) continue;
    char buf[16];
    snprintf(buf, sizeof(buf), "%u", rec->ttl_value);
    if (rec->ttl && strcmp(rec->ttl, buf) == 0) continue; /* unchanged: no new copy in the arena */
    char *new_ttl = arena_strdup(arena, buf);
    if (new_ttl) rec->ttl = new_ttl;
  }
}

/* S4: 読み込み中に倍に伸ばした records を件数に合わせて縮める (1 件 sizeof(dns_record_t))。
 * 公開前の arena に、索引を作る前に呼ぶ (レコードへのポインタを持つものがまだ無い) */
void zone_arena_shrink_records(zone_arena_t *arena) {
  if (arena->count > 0 && arena->count < arena->records_cap) {
    dns_record_t *shrunk = realloc(arena->records, arena->count * sizeof(dns_record_t));
    if (shrunk) {
      arena->records = shrunk;
      arena->records_cap = arena->count;
    }
  }
}

_Thread_local long_work_t *t_long_work;

static void (*_Atomic g_long_work_watch)(long_work_t *);
void long_work_watch_set(void (*watch)(long_work_t *)) { atomic_store_explicit(&g_long_work_watch, watch, memory_order_release); }
void long_work_thread(void) {
  static _Thread_local long_work_t own;
  void (*const watch)(long_work_t *) = atomic_load_explicit(&g_long_work_watch, memory_order_acquire);
  if (!watch) return;
  watch(&own);
  t_long_work = &own;
}

static _Atomic bool g_long_work_hurry;
void long_work_hurry(void) { atomic_store_explicit(&g_long_work_hurry, true, memory_order_relaxed); }

void long_work_fill(void *p, int byte, size_t n) {
  for (size_t o = 0; o < n; o += LONG_WORK_COPY) {
    memset((uint8_t *)p + o, byte, n - o < LONG_WORK_COPY ? n - o : LONG_WORK_COPY);
    long_work_big_step();
  }
}
void *long_work_calloc(size_t n, size_t size) {
  if (!t_long_work || size == 0 || n <= LONG_WORK_COPY / size || n > SIZE_MAX / size) return calloc(n, size);
  void *const p = malloc(n * size);
  if (p) long_work_fill(p, 0, n * size);
  return p;
}
void long_work_copy(void *dst, const void *src, size_t n) {
  for (size_t o = 0; o < n; o += LONG_WORK_COPY) {
    memcpy((uint8_t *)dst + o, (const uint8_t *)src + o, n - o < LONG_WORK_COPY ? n - o : LONG_WORK_COPY);
    long_work_big_step();
  }
}

void long_work_look(long_work_t *w) {
  w->steps = 0;
  struct timespec t;
  if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t) != 0) return;
  const int64_t cpu = (int64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000;
  if (w->cpu_us == 0) {
    w->cpu_us = cpu;
  } else if (cpu - w->cpu_us >= LONG_WORK_US) {
    w->cpu_us = cpu;
    if (atomic_load_explicit(&g_long_work_hurry, memory_order_relaxed) || (w->give_way && !w->give_way(w))) return;
    for (int i = 1;; i++) {
      t = (struct timespec){0, LONG_WORK_SLEEP_US * 1000};
      nanosleep(&t, NULL);
      if (i >= w->sleeps_max || !w->all_busy || !w->all_busy()) break;
    }
  }
}

/* p[0..n) in canonical order (RFC 4034 section 6.1), each name once; how many there are.  Names that are in order already, as in the file of a signer, are compared with their neighbour only */
static size_t names_sort(char **p, size_t n) {
  size_t u = 1, i = 1;
  if (n == 0) return 0;
  for (int c; i < n && (c = cmp_canonical_name_ptr(&p[u - 1], &p[i])) <= 0; i++)
    if (c < 0) p[u++] = p[i];
  if (i == n) return u;
  memmove(p + u, p + i, (n - i) * sizeof(*p));
  n -= i - u;
  qsort(p, n, sizeof(*p), cmp_canonical_name_ptr);
  for (u = i = 1; i < n; i++)
    if (cmp_canonical_name_ptr(&p[u - 1], &p[i]) != 0) p[u++] = p[i];
  return u;
}

static inline bool bit_of(const uint8_t *bits, size_t i) { return bits && (bits[i / 8] >> (i & 7) & 1); }

/* sorted_unique_names, from the records and their hash table.  known: names that are in canonical order already, each once (those of the index before, or of the image that was thawed).  Names that
 * no record has any more are dropped, the new ones sorted and put in, each with about 2 log2(distance) comparisons: a change of some records does not sort the zone anew.
 * No memory: no names (zone_image_freeze() refuses the zone) */
static void index_names(zone_arena_t *a, char **known, size_t n_known) {
  uint8_t *const has = n_known > 0 ? calloc(a->count / 8 + 1, 1) : NULL;      /* the records whose name is a known one */
  char **const names = malloc(a->count * sizeof(*names)), **fresh = NULL;
  size_t k = 0, n_fresh = 0, n = 0, at = 0;
  if (!names) goto out;
  for (size_t i = 0; has && i < n_known; i++) {
    long_work_step();
    char *name = NULL;
    for (int r = *zone_arena_slot(a, known[i]); r >= 0; r = a->records[r].next_record) {
      if (!domain_names_match_ci(a->records[r].name, known[i])) continue;
      if (!name) name = a->records[r].name;
      has[r / 8] |= (uint8_t)(1u << (r & 7));
    }
    if (name) known[k++] = name;
  }
  for (size_t i = 0; i < a->count; i++) {
    long_work_step();
    n_fresh += a->records[i].name && !bit_of(has, i);
  }
  if (k > 0 && n_fresh > 0 && !(fresh = malloc(n_fresh * sizeof(*fresh)))) goto out;
  if (!fresh) fresh = names;                   /* (nothing to merge) */
  size_t f = 0;
  for (size_t i = 0; f < n_fresh; i++) {
    long_work_step();
    if (a->records[i].name && !bit_of(has, i)) fresh[f++] = a->records[i].name;
  }
  n_fresh = names_sort(fresh, n_fresh);
  if (fresh == names) n = n_fresh;
  for (size_t j = 0; fresh != names && j < n_fresh; j++) {
    size_t lo = at, step = 1, hi;              /* known[lo] is the first one that is not before fresh[j] */
    for (; lo + step <= k && cmp_canonical_name_ptr(&known[lo + step - 1], &fresh[j]) < 0; step *= 2) lo += step;
    hi = lo + step <= k ? lo + step - 1 : k;
    while (lo < hi) {
      const size_t mid = lo + (hi - lo) / 2;
      if (cmp_canonical_name_ptr(&known[mid], &fresh[j]) < 0) lo = mid + 1;
      else hi = mid;
    }
    memcpy(names + n, known + at, (lo - at) * sizeof(*names));
    n += lo - at;
    at = lo;
    if (at == k || cmp_canonical_name_ptr(&known[at], &fresh[j]) != 0) names[n++] = fresh[j];      /* (else the same name with other escapes) */
  }
  if (k > at) memcpy(names + n, known + at, (k - at) * sizeof(*names));
  n += k - at;
  a->sorted_unique_names = names;
  a->sorted_unique_count = n;
  if (fresh == names) fresh = NULL;
out:
  if (n == 0) {
    free(names);
    a->sorted_unique_names = NULL;
  }
  free(fresh);
  free(has);
}

static bool nsec_usable(const dns_record_t *rec) { return rec->type_code == 47 && (rec->generic_data ? rec->generic_len >= 1 : rec->rdata_count >= 1 && rec->rdata[0]); }

static int build_index(zone_arena_t *arena, bool harmonize_ttls, char **known, size_t n_known) {
  /* checked in every build (an assert() vanishes under NDEBUG): the wildcard lookup of the query engine relies on this constant */
  if (calc_fnv1a_str("*.") != FNV1A_WILDCARD_PREFIX_HASH) return -1;
  if (arena->hash_table) {
    free(arena->hash_table);
    arena->hash_table = NULL;
  }
  zone_arena_free_sorted_indexes(arena);
  arena->hash_size = next_pow2(arena->count * 2);
  if (arena->hash_size == 0) arena->hash_size = 1;
  arena->hash_table = malloc(sizeof(int) * arena->hash_size);
  if (!arena->hash_table) {
    /* log only: the load fails */
    syslog(LOG_ERR, "[Zone] build_zone_index: OOM during hash_table allocation");
    return -1;
  }
  long_work_fill(arena->hash_table, 0xff, arena->hash_size * sizeof(int));      /* (-1) */

  size_t nsec_cnt = 0;
  for (size_t i = arena->count; i-- > 0; ) {
    long_work_step();
    dns_record_t *rec = &arena->records[i];
    if (!rec->name)
      continue;
    int *head = zone_arena_slot(arena, rec->name);
    rec->next_record = *head;
    *head = (int)i;
    nsec_cnt += nsec_usable(rec);
  }

  if (harmonize_ttls) {
    harmonize_rrset_ttls(arena);
  }

  if (arena->count > 0) index_names(arena, known, n_known);

  if (nsec_cnt > 0) {
    arena->nsec_records = malloc(sizeof(dns_record_t *) * nsec_cnt);
    if (arena->nsec_records) {
      /* in the canonical order of their owners, which the names have already; in the order of the zone at one owner */
      for (size_t i = 0; i < arena->sorted_unique_count; i++) {
        const char *const name = arena->sorted_unique_names[i];
        long_work_step();
        for (int r = *zone_arena_slot(arena, name); r >= 0; r = arena->records[r].next_record)
          if (nsec_usable(&arena->records[r]) && domain_names_match_ci(arena->records[r].name, name)) arena->nsec_records[arena->nsec_count++] = &arena->records[r];
      }
    } else {
      /* X-22: without the index every NSEC lookup would scan the whole zone (the random-subdomain cost of R-34);
       * fail like the NSEC3 index instead (the callers treat it as a load / transfer / UPDATE failure). */
      /* log only: the load fails */
      syslog(LOG_ERR, "[Zone] build_zone_index: OOM during NSEC index allocation");
      return -1;
    }
  }

  if (build_nsec3_index(arena) != 0) {
    /* log only: the load fails */
    syslog(LOG_ERR, "[Zone] build_zone_index: OOM during NSEC3 index allocation");
    return -1;
  }
  select_nsec3_params(arena);
  return 0;
}

int build_zone_index(zone_arena_t *arena, bool harmonize_ttls) {
  char **const known = arena->sorted_unique_names;
  const size_t n_known = known ? arena->sorted_unique_count : 0;
  arena->sorted_unique_names = NULL;
  const int rc = build_index(arena, harmonize_ttls, known, n_known);
  free(known);
  return rc;
}

/* RFC 6672 section 2.4: nothing may exist below a DNAME (a name whose ancestor owns a DNAME RR).
 * R3-Z1 (review of 2026-12-11): the owners of the DNAME RRs are put in a set once and the ancestors of each record's owner are looked up in it
 * (records x label depth).  Walking the hash chain of each ancestor instead rescans every RR of the ancestor's owner for every record below it
 * (N apex TXT + N child names = N^2 compares, with no DNAME in the zone at all); a zone with no DNAME RR returns at once. */
int validate_zone_dname(zone_arena_t *arena, parse_error_t *err) {
  if (!arena || !arena->hash_table) return 0;
  size_t ndname = 0;
  for (size_t i = 0; i < arena->count; i++) {
    long_work_step();
    if (arena->records[i].name && arena->records[i].type_code == 39) ndname++;
  }
  if (ndname == 0) return 0;

  size_t set_size = next_pow2(ndname * 2), set_mask = set_size - 1;
  int *set = malloc(sizeof(int) * set_size);   /* index of a DNAME record per distinct owner, -1 = empty (open addressing) */
  if (!set) {
    if (err) {
      err->error_message = "Out of memory checking for records under a DNAME (RFC 6672)";
      err->error_offset = 0;
      err->token_length = 0;
      err->file_path = NULL;
    }
    return -1;
  }
  for (size_t i = 0; i < set_size; i++)
    set[i] = -1;
  for (size_t i = 0; i < arena->count; i++) {
    long_work_step();
    const dns_record_t *rec = &arena->records[i];
    if (!rec->name || rec->type_code != 39) continue;
    size_t s = zone_build_hash(rec->name, 0) & set_mask;
    while (set[s] >= 0 && strcasecmp(arena->records[set[s]].name, rec->name) != 0)
      s = (s + 1) & set_mask;
    if (set[s] < 0) set[s] = (int)i;   /* (an owner with several DNAME RRs is in the set once) */
  }

  int rc = 0;
  for (size_t i = 0; i < arena->count && rc == 0; i++) {
    long_work_step();
    dns_record_t *rec = &arena->records[i];
    if (!rec->name) continue;
    const char *parent = rec->name;
    while ((parent = strchr_unescaped(parent, '.')) != NULL) {
      parent++;
      if (*parent == '\0') break;
      size_t s = zone_build_hash(parent, 0) & set_mask;
      while (set[s] >= 0) {
        if (strcasecmp(arena->records[set[s]].name, parent) == 0) {
          if (err) {
            err->error_message = "Record exists under a DNAME (RFC 6672 violation)";
            // Approximate offset/length for error reporting if possible, else 0
            err->error_offset = 0;
            err->token_length = 0;
            err->file_path = NULL;
          }
          rc = -1;
          break;
        }
        s = (s + 1) & set_mask;
      }
      if (rc != 0) break;
    }
  }
  free(set);
  return rc;
}

/* B9a (design 3.6b): the rules for PowerDNS's ALIAS (TYPE 65401) and LUA (TYPE 65402) records of CLASS IN.  Not the Extended AXFR
 * records of CLASS 65302 that share the numbers.
 *  - the RDATA must be what the types are: ALIAS = one uncompressed domain name filling the RDATA (RFC 3597 section 4); LUA = a
 *    16-bit type and one or more <character-string>s filling the RDATA.
 *  - an ALIAS name must not also have an A or AAAA RRset: the ALIAS stands for those RRsets (PowerDNS has no rule, but the answer would
 *    be one or the other depending on the mode).  Other types (TXT, MX, NS, ...) may coexist.
 *  - a zone with an ALIAS must not hold DNSSEC records (DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM): an expanded answer cannot be signed
 *    offline (a PRESIGNED zone, or a signed zone file, fails).
 * One implementation for the loaders (via zone_image_freeze(), so every path that publishes a zone), the database reader and karicheck.
 * `detail` receives the message, which err->error_message then points to. */
bool pdns_alias_rdata_ok(const uint8_t *rd, size_t len) {
  size_t p = 0;
  for (;;) {
    if (p >= len) return false;
    uint8_t l = rd[p++];
    if (l == 0) return p == len;
    if (l > 63 || len - p < l) return false;
    p += l;
  }
}

bool pdns_lua_rdata_ok(const uint8_t *rd, size_t len) {
  if (len < 3) return false;
  size_t p = 2;
  while (p < len) {
    size_t l = rd[p++];
    if (len - p < l) return false;
    p += l;
  }
  return true;
}

/* Singleton types: an owner name has at most one RR of them (BIND 9.20: DNS_RDATATYPEATTR_SINGLETON, enforced by dns_rdataslab_fromrdataset()
 * and dns_rdataslab_merge() with DNS_R_SINGLETON "multiple RRs of singleton type" after duplicates were dropped, so a zone file, a transfer
 * and an UPDATE that would give a name two different ones are all refused; lib/ns/update.c replaces_p() names only CNAME, DNAME, SOA, NSEC,
 * RRSIG, WKS and NSEC3PARAM as replaced, so an UPDATE adding a second one fails instead of replacing).  RESINFO (RFC 9606 section 3) is the
 * one this server knows that BIND marks so (resinfo_261.c RRTYPE_RESINFO_ATTRIBUTES), and CNAME (RFC 1034 section 3.6.2) and DNAME (RFC 6672
 * section 2.4) are singletons too (review low L4 dns_zone_lint.c [B5]; BIND cname_5.c, dname_39.c): a zone file, a transfer or a database
 * that gives one name two different CNAMEs is refused.  A dynamic UPDATE is not affected: it replaces the CNAME or DNAME (RFC 2136
 * section 3.4.2.2, update_replaces()) before the zone is built.  SOA has its own rules.  Two RRs with the same RDATA are one RR, and so
 * are two that tinydns locations, $LOCATION-TAG / $ECS-SUBNET-TAG tags or a tinydns timestamp keep apart (a query gets the one that fits
 * the client).  The index must exist (build_zone_index()).  0 = ok, -1 with `detail` filled. */
static int validate_zone_singletons(const zone_arena_t *arena, char *detail, size_t detail_cap) {
  if (!arena->hash_table) return 0;
  uint8_t *ba = NULL, *bb = NULL, *done = NULL;
  int rc = 0;
  /* Every RR must equal the first RR of its class (owner, type, class, location, tags, time stamp: an equivalence, and so is the equality of the
   * RDATA).  The first RR of a class is compared with the others, which are then marked done and are not looked at again: each RR is made canonical
   * once and compared once (the pairwise comparison this replaces took n(n-1)/2 comparisons of two canonical RDATAs for the n RRs of an owner, and
   * an inbound transfer can bring any number of them, H5-1). */
  for (size_t i = 0; i < arena->count && rc == 0; i++) {
    long_work_step();
    const dns_record_t *a = &arena->records[i];
    if ((a->type_code != 261 && a->type_code != 5 && a->type_code != 39) || !a->name) continue;
    if (!ba) {
      ba = (uint8_t *)malloc(65535);
      bb = (uint8_t *)malloc(65535);
      done = (uint8_t *)calloc(arena->count / 8 + 1, 1);   /* (one bit for each RR) */
      if (!ba || !bb || !done) {
        snprintf(detail, detail_cap, "out of memory checking the singleton records");
        rc = -1;
        break;
      }
    }
    if (done[i >> 3] & (1u << (i & 7))) continue;
    long la = -2;   /* (canonical RDATA of a: made when the first RR of its class turns up) */
    for (int j = *zone_arena_slot(arena, a->name); j != -1; j = arena->records[j].next_record) {
      const dns_record_t *b = &arena->records[j];
      if ((size_t)j <= i || (done[(size_t)j >> 3] & (1u << ((size_t)j & 7))) || b->type_code != a->type_code || !b->name || b->class_val != a->class_val || !domain_names_match_ci(a->name, b->name))
        continue;
      if (!dns_record_same_visibility(a, b)) continue;   /* (the same class as the lint and the zone text: location, time stamp and countdown, tags without case) */
      done[(size_t)j >> 3] |= (uint8_t)(1u << ((size_t)j & 7));
      if (la == -2) la = dns_record_canonical_rdata(a, ba, 65535);
      long lb = dns_record_canonical_rdata(b, bb, 65535);
      if (la >= 0 && lb >= 0 && la == lb && memcmp(ba, bb, (size_t)la) == 0) continue;   /* the same RR twice */
      snprintf(detail, detail_cap, "multiple RRs of singleton type: '%.200s' has more than one %s record (%s)", a->name,
               a->type_code == 5 ? "CNAME" : a->type_code == 39 ? "DNAME" : "RESINFO",
               a->type_code == 5 ? "RFC 1034 section 3.6.2" : a->type_code == 39 ? "RFC 6672 section 2.4" : "RFC 9606 section 3");
      rc = -1;
      break;
    }
  }
  free(ba);
  free(bb);
  free(done);
  return rc;
}

/* 0.8: a CNAME stands alone at its owner (RFC 1034 section 3.6.2, RFC 2181 section 10.1), but for the RRSIG and NSEC records of a signed zone (RFC 4035 section 2.5) and for NSEC3, whose owners are no names of the
 * zone: BIND 9.20.32 (dns_rdatatype_atcname()) keeps them in a tree of their own.  The one list: the zones the server loads from any source, karicheck, the import, UPDATE. */
bool dns_type_beside_cname(uint16_t type) { return type == 46 || type == 47 || type == 50; }

/* Can one client see both, at one time?  A client has one tinydns location, one $LOCATION tag and one $ECS-SUBNET tag (the first definition that matches it), and sees the records without any beside its own; a
 * tinydns time stamp is the begin of a record, or its end (the countdown). */
bool dns_rr_vis_meet(const dns_rr_vis_t *a, const dns_rr_vis_t *b) {
  if ((a->loc[0] || a->loc[1]) && (b->loc[0] || b->loc[1]) && (a->loc[0] != b->loc[0] || a->loc[1] != b->loc[1])) return false;
  for (int t = 0; t < 2; t++)
    if (a->tag[t] && b->tag[t] && strcasecmp(a->tag[t], b->tag[t]) != 0) return false;
  if (a->ttd && b->ttd && a->countdown != b->countdown) return a->countdown ? a->ttd > b->ttd : b->ttd > a->ttd;
  return true;
}

/* what a record restricts: bit 0 the tinydns location, bit 1 and 2 the tags */
static unsigned vis_dims(const dns_rr_vis_t *v) { return (v->loc[0] || v->loc[1] ? 1u : 0u) | (v->tag[0] ? 2u : 0u) | (v->tag[1] ? 4u : 0u); }
static uint64_t vis_hash(const dns_rr_vis_t *v, unsigned dims, unsigned mask) {                    /* (zone_build_hash() has a key of the process: whoever sends the zone cannot choose tags that share a slot) */
  uint64_t h = mask << 4 | dims;
  const char loc[2] = { dims & 1u ? v->loc[0] : 0, dims & 1u ? v->loc[1] : 0 };
  h = zone_build_hash_data(loc, 2, h);
  for (int t = 0; t < 2; t++) h = zone_build_hash(dims & (2u << t) ? v->tag[t] : "", h ^ (uint64_t)(t + 1));
  return h;
}
static bool vis_same(const dns_rr_vis_t *a, unsigned da, const dns_rr_vis_t *b, unsigned db) {
  if (da != db) return false;
  if ((da & 1u) && (a->loc[0] != b->loc[0] || a->loc[1] != b->loc[1])) return false;
  for (int t = 0; t < 2; t++)
    if ((da & (2u << t)) && strcasecmp(a->tag[t], b->tag[t]) != 0) return false;
  return true;
}
typedef struct { size_t c; int64_t start, end; uint8_t mask, dims; bool used, open_start, open_end; } vis_slot_t;

/* The first of the no records `o` that a client sees together with one of the nc CNAME records `c` of the same owner: 1 (*oi), 0 none, -1 out of memory.  Not pair by pair: a transfer can bring any number of both.  The
 * CNAMEs are entered under what they restrict, once for each combination of restrictions that the others have (at most 8); a record then asks for the CNAMEs that restrict the same thing or nothing there. */
int dns_cname_conflict(const dns_rr_vis_t *c, size_t nc, const dns_rr_vis_t *o, size_t no, size_t *oi) {
  if (nc == 0 || no == 0) return 0;
  if (nc == 1 || no == 1 || nc * no <= 64) {
    for (size_t k = 0; k < no; k++)
      for (size_t i = 0; i < nc; i++)
        if (dns_rr_vis_meet(&c[i], &o[k])) {
          *oi = k;
          return 1;
        }
    return 0;
  }
  const size_t size = (size_t)next_pow2(nc * 16);
  vis_slot_t *tab = calloc(size, sizeof(*tab));
  if (!tab) return -1;
  unsigned masks = 0;
  for (size_t k = 0; k < no; k++) masks |= 1u << vis_dims(&o[k]);
  for (unsigned m = 0; m < 8; m++) {
    if (!(masks & (1u << m))) continue;
    for (size_t i = 0; i < nc; i++) {
      const unsigned d = vis_dims(&c[i]) & m;                /* (what the others do not restrict does not keep the two apart) */
      size_t s = (size_t)vis_hash(&c[i], d, m) & (size - 1);
      while (tab[s].used && !(tab[s].mask == m && vis_same(&c[tab[s].c], tab[s].dims, &c[i], d))) s = (s + 1) & (size - 1);
      vis_slot_t *const t = &tab[s];
      if (!t->used) *t = (vis_slot_t){ .c = i, .start = INT64_MAX, .end = INT64_MIN, .mask = (uint8_t)m, .dims = (uint8_t)d, .used = true };
      /* the times at which some CNAME of the slot is seen: from `start` on, until `end` */
      if (c[i].ttd == 0) t->open_start = t->open_end = true;
      else if (c[i].countdown) {
        t->open_start = true;
        if (c[i].ttd > t->end) t->end = c[i].ttd;
      } else {
        t->open_end = true;
        if (c[i].ttd < t->start) t->start = c[i].ttd;
      }
    }
  }
  int rc = 0;
  for (size_t k = 0; k < no && rc == 0; k++) {
    const unsigned m = vis_dims(&o[k]);
    for (unsigned d = m;; d = (d - 1) & m) {                 /* every part of what it restricts */
      size_t s = (size_t)vis_hash(&o[k], d, m) & (size - 1);
      while (tab[s].used && !(tab[s].mask == m && vis_same(&c[tab[s].c], tab[s].dims, &o[k], d))) s = (s + 1) & (size - 1);
      const vis_slot_t *const t = &tab[s];
      if (t->used && (o[k].ttd == 0 || (o[k].countdown ? t->open_start || t->start < o[k].ttd : t->open_end || t->end > o[k].ttd))) {
        *oi = k;
        rc = 1;
        break;
      }
      if (d == 0) break;
    }
  }
  free(tab);
  return rc;
}

static dns_rr_vis_t record_vis(const dns_record_t *r) {
  return (dns_rr_vis_t){ { r->tinydns_loc[0], r->tinydns_loc[1] }, { r->bind_location_tag, r->ecs_subnet_tag }, (int64_t)r->tinydns_ttd, r->tinydns_ttl_countdown };
}

/* The next owner, from record *i on, that has a CNAME and a record that may not stand beside it: 1, *i the CNAME, *other the record; 0 none, -1 out of memory.  *done (NULL at first, the caller frees it) has the CNAMEs
 * whose owner was looked at.  The index must exist (build_zone_index()).  A zone without a CNAME costs one look at each record. */
static bool record_over(const dns_record_t *r, int64_t now) { return dns_rr_vis_over((int64_t)r->tinydns_ttd, r->tinydns_ttl_countdown, now); }
int zone_cname_conflict_next(const zone_arena_t *arena, uint8_t **done, size_t *i, size_t *other) {
  if (!arena || !arena->hash_table) return 0;
  const int64_t now = (int64_t)time(NULL);
  for (; *i < arena->count; (*i)++) {
    const dns_record_t *r = &arena->records[*i];
    if (r->type_code != 5 || !r->name || record_over(r, now)) continue;
    if (*done && ((*done)[*i >> 3] & (1u << (*i & 7)))) continue;
    size_t nc = 0, no = 0, first = 0;
    bool plain_c = false, plain_o = false;
    for (int j = *zone_arena_slot(arena, r->name); j != -1; j = arena->records[j].next_record) {
      const dns_record_t *b = &arena->records[j];
      if (!b->name || (b->type_code != 5 && dns_type_beside_cname(b->type_code)) || !domain_names_match_ci(r->name, b->name)) continue;
      if (record_over(b, now)) continue;
      const bool plain = !dns_record_is_restricted(b);
      if (b->type_code == 5) {
        nc++;
        plain_c = plain_c || plain;
        if ((size_t)j != *i) {
          if (!*done && !(*done = calloc(arena->count / 8 + 1, 1))) return -1;
          (*done)[(size_t)j >> 3] |= (uint8_t)(1u << ((size_t)j & 7));
        }
      } else {
        if (no == 0 || (plain && !plain_o)) first = (size_t)j;
        no++;
        plain_o = plain_o || plain;
      }
    }
    if (no == 0) continue;
    if (plain_c || plain_o) {                                /* (one that every client sees at any time) */
      *other = first;
      return 1;
    }
    dns_rr_vis_t *v = malloc((nc + no) * sizeof(*v));
    size_t *at = malloc(no * sizeof(*at)), c = 0, o = 0, hit = 0;
    int rc = v && at ? 0 : -1;
    for (int j = *zone_arena_slot(arena, r->name); rc == 0 && j != -1; j = arena->records[j].next_record) {
      const dns_record_t *b = &arena->records[j];
      if (!b->name || (b->type_code != 5 && dns_type_beside_cname(b->type_code)) || !domain_names_match_ci(r->name, b->name)) continue;
      if (record_over(b, now)) continue;
      if (b->type_code == 5) v[c++] = record_vis(b);
      else {
        at[o] = (size_t)j;
        v[nc + o++] = record_vis(b);
      }
    }
    if (rc == 0 && (rc = dns_cname_conflict(v, nc, v + nc, no, &hit)) == 1) *other = at[hit];
    free(v);
    free(at);
    if (rc != 0) return rc;
  }
  return 0;
}

/* 0.8: no name of the zone has a CNAME beside other data.  0, or -1 with `detail` (and err: where the other record is) */
int validate_zone_cname(const zone_arena_t *arena, parse_error_t *err, char *detail, size_t detail_cap) {
  uint8_t *done = NULL;
  size_t i = 0, other = 0;
  const int rc = zone_cname_conflict_next(arena, &done, &i, &other);
  free(done);
  if (rc == 0) return 0;
  if (err) memset(err, 0, sizeof(*err));
  if (rc < 0) {
    snprintf(detail, detail_cap, "out of memory checking the CNAME records");
  } else {
    const dns_record_t *const o = &arena->records[other];
    char tn[16];
    snprintf(tn, sizeof(tn), "TYPE%u", (unsigned)o->type_code);
    const dns_record_t *const at = arena->records[i].line > o->line || o->file_no != arena->records[i].file_no ? &arena->records[i] : o;      /* (the later of the two, as named-checkzone says it) */
    char where[320] = "";
    if (at->line && at->file_no < arena->file_buf_count && arena->file_paths[at->file_no])
      snprintf(where, sizeof(where), " at %.280s:%u", arena->file_paths[at->file_no], (unsigned)at->line);
    snprintf(detail, detail_cap, "CNAME and other data%s: '%.255s' has a CNAME and a record of type %.20s (RFC 1034 section 3.6.2)", where, o->name, o->type ? o->type : tn);
    if (err) {
      err->error_line = at->line;
      err->file_path = at->line && at->file_no > 0 && at->file_no < arena->file_buf_count ? arena->file_paths[at->file_no] : NULL;
    }
  }
  if (err) err->error_message = detail;
  return -1;
}

bool zone_record_rdata_fault(const dns_record_t *r, uint8_t *buf, size_t cap, dns_rdata_fault_t *kind, const char **why) {
  *kind = DNS_RDF_OK;
  *why = NULL;
  if (!r->name || r->generic_data) return false;     /* (RDATA octets were checked where they came in: "\#", tinydns ':', the wire) */
  if (!dns_rdata_has_structure_rule(r->type_code)) return false;   /* a type without rules */
  /* (the text form of A, AAAA, NID, ... is written at its size, and that of a TXT as one string at least: the hot types of big zones) */
  if (dns_rdata_fixed_len(r->type_code) || r->type_code == 16) return false;
  long n = dns_record_canonical_rdata(r, buf, cap);
  if (n < 0) return false;                           /* unencodable: the parser refused the line (zone_text_rdata_check()); zone_arena_drop_unencodable() is the last guard */
  *kind = dns_rdata_structure_check(r->type_code, buf, (size_t)n, why);
  return *kind != DNS_RDF_OK;
}

int validate_zone_rdata(const zone_arena_t *arena, parse_error_t *err, char *detail, size_t detail_cap) {
  if (!arena || !arena->records || arena->count == 0) return 0;
  uint8_t *buf = malloc(65535);
  if (!buf) {
    snprintf(detail, detail_cap, "out of memory checking the RDATA");
    goto fail;
  }
  for (size_t i = 0; i < arena->count; i++) {
    long_work_step();
    const dns_record_t *r = &arena->records[i];
    dns_rdata_fault_t kind;
    const char *why;
    if (zone_record_rdata_fault(r, buf, 65535, &kind, &why)) {
      snprintf(detail, detail_cap, "record '%.300s' type %s: %s", r->name, r->type ? r->type : "?", why);
      free(buf);
      goto fail;
    }
  }
  free(buf);
  return 0;
fail:
  if (err) {
    err->error_message = detail;
    err->error_offset = 0;
    err->token_length = 0;
    err->file_path = NULL;
  }
  return -1;
}

/* true (detail filled) when the apex has NSEC3PARAM RRs and none of them has hash algorithm 1 (SHA-1, RFC 5155 s11): BIND 9.20 then does not
 * load the zone (zone.c check_nsec3param(): "unsupported nsec3 hash algorithm: N", "no supported nsec3 hash algorithm"), from a zone file or
 * a transfer.  With one of algorithm 1 beside them it loads the zone and warns; select_nsec3_params() ignores the others (RFC 5155 s7.4).
 * An apex NSEC3PARAM whose algorithm cannot be read lets the zone pass this check (the RDATA checks report such an RR). */
static bool zone_apex_nsec3param_unsupported(const zone_arena_t *arena, char *detail, size_t detail_cap) {
  const char *apex = NULL;
  for (size_t i = 0; i < arena->count && !apex; i++)
    if (arena->records[i].name && arena->records[i].type_code == 6) apex = arena->records[i].name;
  if (!apex) return false;
  size_t n = 0;
  int first_alg = -1;
  for (size_t i = 0; i < arena->count; i++) {
    long_work_step();
    const dns_record_t *r = &arena->records[i];
    if (r->type_code != 51 || !r->name || !domain_names_match_ci(r->name, apex)) continue;
    uint8_t alg;
    if (r->generic_data ? r->generic_len < 1 : (r->rdata_count < 1 || !parse_u8(r->rdata[0], &alg))) return false;
    if (r->generic_data) alg = r->generic_data[0];
    if (alg == 1) return false;
    if (n++ == 0) first_alg = alg;
  }
  if (n == 0) return false;
  snprintf(detail, detail_cap, "no NSEC3PARAM at '%.200s' has a supported hash algorithm (%zu with hash algorithm %d%s; only 1, SHA-1, is defined: "
           "RFC 5155 section 11; BIND 9.20 does not load such a zone either)", apex, n, first_alg, n > 1 ? " and others" : "");
  return true;
}

int validate_zone_pdns_types(const zone_arena_t *arena, parse_error_t *err, char *detail, size_t detail_cap) {
  if (!arena || !arena->records || arena->count == 0) return 0;
  size_t n_alias = 0;
  bool dnssec = false;
  const char *dnssec_owner = NULL;
  if (validate_zone_singletons(arena, detail, detail_cap) != 0) goto fail;   /* every publish path calls this function (freeze, database reader, karicheck) */
  /* NSEC3 iterations are not refused: BIND 9.20 loads a zone with any count (named-checkzone and named only warn "excessive NSEC3PARAM
   * iterations N > 50"), and so does every source of a zone here.  A query never hashes more than ZONE_MAX_NSEC3_ITERATIONS times (RFC 9276
   * s3.2): select_nsec3_params() does not use an NSEC3PARAM above it, and the zone image holds no NSEC3 parameters above it (dns_zone_image.c).
   * The apex NSEC3PARAM RRs need one of hash algorithm 1 (SHA-1, RFC 5155 s11), as BIND 9.20 does (zone.c check_nsec3param(): "no supported
   * nsec3 hash algorithm": neither the zone file nor the transfer is loaded; measured with named-checkzone and named 9.20.31).  An NSEC3PARAM elsewhere is
   * not looked at (the owner of an NSEC3PARAM is the apex, RFC 5155 s4), nor is the hash algorithm of an NSEC3 RR (BIND loads any). */
  if (zone_apex_nsec3param_unsupported(arena, detail, detail_cap)) goto fail;
  for (size_t i = 0; i < arena->count; i++) {
    long_work_step();
    const dns_record_t *r = &arena->records[i];
    if (r->class_val != 1 && r->class_val != 0) continue;
    if (r->type_code == DNS_TYPE_PDNS_ALIAS || r->type_code == DNS_TYPE_PDNS_LUA) {
      bool alias = r->type_code == DNS_TYPE_PDNS_ALIAS;
      if (!r->generic_data || !(alias ? pdns_alias_rdata_ok(r->generic_data, r->generic_len)
                                       : pdns_lua_rdata_ok(r->generic_data, r->generic_len))) {
        snprintf(detail, detail_cap, "%s record at '%.200s' has malformed RDATA (%s)", alias ? "ALIAS" : "LUA", r->name ? r->name : "",
                 alias ? "one uncompressed domain name expected" : "a 16-bit type and <character-string>s expected");
        goto fail;
      }
      if (alias) n_alias++;
    } else if (!dnssec && (r->type_code == 46 || r->type_code == 47 || r->type_code == 48 || r->type_code == 50 || r->type_code == 51)) {
      dnssec = true;
      dnssec_owner = r->name;
    }
  }
  if (n_alias == 0) return 0;
  if (dnssec) {
    snprintf(detail, detail_cap, "the zone has ALIAS records and DNSSEC records (first at '%.200s'): an ALIAS answer cannot be signed offline",
             dnssec_owner ? dnssec_owner : "");
    goto fail;
  }
  /* the owners of the ALIAS records, in a small open-addressing set */
  size_t cap = 16;
  while (cap < n_alias * 2) cap <<= 1;
  const char **set = (const char **)calloc(cap, sizeof(*set));
  if (!set) {
    snprintf(detail, detail_cap, "out of memory checking the ALIAS records");
    goto fail;
  }
  for (size_t i = 0; i < arena->count; i++) {
    long_work_step();
    const dns_record_t *r = &arena->records[i];
    if (r->type_code != DNS_TYPE_PDNS_ALIAS || (r->class_val != 1 && r->class_val != 0) || !r->name) continue;
    size_t h = zone_build_hash(r->name, 0) & (cap - 1);
    while (set[h] && !domain_names_match_ci(set[h], r->name)) h = (h + 1) & (cap - 1);
    set[h] = r->name;
  }
  const char *bad = NULL;
  for (size_t i = 0; i < arena->count && !bad; i++) {
    long_work_step();
    const dns_record_t *r = &arena->records[i];
    if ((r->type_code != 1 && r->type_code != 28) || (r->class_val != 1 && r->class_val != 0) || !r->name) continue;
    size_t h = zone_build_hash(r->name, 0) & (cap - 1);
    while (set[h]) {
      if (domain_names_match_ci(set[h], r->name)) { bad = r->name; break; }
      h = (h + 1) & (cap - 1);
    }
  }
  free(set);
  if (bad) {
    snprintf(detail, detail_cap, "'%.200s' has an ALIAS record and an A or AAAA record: the ALIAS stands for those RRsets", bad);
    goto fail;
  }
  return 0;
fail:
  if (err) {
    err->error_message = detail;
    err->error_offset = 0;
    err->token_length = 0;
    err->file_path = NULL;
  }
  return -1;
}

int validate_zone_name_lengths(zone_arena_t *arena, parse_error_t *err) {
  if (!arena || !arena->hash_table) return 0;
  for (size_t i = 0; i < arena->count; i++) {
    long_work_step();
    dns_record_t *rec = &arena->records[i];
    
    // Check owner name
    if (rec->name && strlen(rec->name) > 1024) {
        if (err) {
            err->error_message = "Owner name exceeds maximum supported length (1024 bytes)";
            err->error_offset = 0;
            err->token_length = 0;
            err->file_path = NULL;
        }
        return -1;
    }
    
    // Check RDATA domain names based on type
    for (int j = 0; j < rec->rdata_count; j++) {
        bool is_domain_name = zone_rdata_name_field(rec->type_code, j);
        if (is_domain_name && rec->rdata[j] && strlen(rec->rdata[j]) > 1024) {
            if (err) {
                err->error_message = "RDATA domain name exceeds maximum supported length (1024 bytes)";
                err->error_offset = 0;
                err->token_length = 0;
                err->file_path = NULL;
            }
            return -1;
        }
    }
  }
  return 0;
}


/* ゾーン外のレコード (オーナーが apex でもその下でもない) を取り除く。
 * RFC 1034 §4.2: ゾーンは apex とその下のデータからなる。RFC 5936 §2.2: AXFR は
 * そのゾーンを転送する。ゾーン外のデータを読み込むと AXFR で送られ、セカンダリが
 * 受け取れない (R-27)。BIND と同様に警告して無視する。
 * build_zone_index() より前 (レコードの添字を指すものが無い間) に呼ぶこと。
 * report が NULL でなければ、取り除くレコードごとに呼ぶ。戻り値は取り除いた件数。 */
size_t zone_arena_drop_out_of_zone(zone_arena_t *arena, const char *apex,
                                   void (*report)(const dns_record_t *rec, void *ud), void *ud) {
  if (!arena || !apex || !arena->records) return 0;
  size_t kept = 0, dropped = 0;
  for (size_t i = 0; i < arena->count; i++) {
    long_work_step();
    dns_record_t *r = &arena->records[i];
    if (r->name && !domain_name_is_at_or_below(r->name, apex)) {
      if (report) report(r, ud);
      dropped++;
      continue;
    }
    if (kept != i) arena->records[kept] = *r;
    kept++;
  }
  arena->count = kept;
  return dropped;
}

/* X-32: RDATA をワイヤ形式に書けないレコード (パーサは受け付けたが値が型の形式に合わないもの) を取り除く。
 * 残しておくと応答から黙って落ち、AXFR はそのレコードで転送を打ち切る (後ろのレコードが届かない)。
 * zone_arena_drop_out_of_zone() と同じく build_zone_index() より前に呼ぶ。戻り値は取り除いた件数。 */
size_t zone_arena_drop_unencodable(zone_arena_t *arena, void (*report)(const dns_record_t *rec, void *ud), void *ud) {
  if (!arena || !arena->records) return 0;
  /* ゾーンの読み込みはクエリの経路ではないので、作業領域はヒープに 1 回だけ取る */
  uint8_t *buf = malloc(65535);
  if (!buf) return 0;
  size_t kept = 0, dropped = 0;
  for (size_t i = 0; i < arena->count; i++) {
    long_work_step();
    dns_record_t *r = &arena->records[i];
    if (dns_record_canonical_rdata(r, buf, 65535) < 0) {
      if (report) report(r, ud);
      dropped++;
      continue;
    }
    if (kept != i) arena->records[kept] = *r;
    kept++;
  }
  arena->count = kept;
  free(buf);
  return dropped;
}

/* B8t-1: SOA RRs at the apex */
bool dns_record_is_restricted(const dns_record_t *r) {
  return r->tinydns_loc[0] != 0 || r->tinydns_loc[1] != 0 || r->tinydns_ttd != 0 || r->ecs_subnet_tag != NULL ||
         r->bind_location_tag != NULL;
}

/* A $LOCATION-TAG / $ECS-SUBNET-TAG name is matched without regard to case everywhere else (dns_record_same_visibility(), zone_image_record_visible(),
 * the lint's cmp_tag_ci()), so two RRs whose tags differ only in case are one class here too. */
static bool tags_equal_ci(const char *a, const char *b) {
  if (!a || !b) return a == b;
  return strcasecmp(a, b) == 0;
}

bool dns_record_same_visibility(const dns_record_t *a, const dns_record_t *b) {
  return a->tinydns_loc[0] == b->tinydns_loc[0] && a->tinydns_loc[1] == b->tinydns_loc[1] && a->tinydns_ttd == b->tinydns_ttd &&
         a->tinydns_ttl_countdown == b->tinydns_ttl_countdown && tags_equal_ci(a->bind_location_tag, b->bind_location_tag) &&
         tags_equal_ci(a->ecs_subnet_tag, b->ecs_subnet_tag);
}

const dns_record_t *zone_arena_reference_soa(const zone_arena_t *arena, const char *zone) {
  const dns_record_t *first = NULL;
  if (!arena || !arena->records || !zone) return NULL;
  for (size_t i = 0; i < arena->count; i++) {
    long_work_step();
    const dns_record_t *r = &arena->records[i];
    if (r->type_code != 6 || r->rdata_count < 7 || !r->name || !domain_names_match_ci(r->name, zone)) continue;
    if (!dns_record_is_restricted(r)) return r;
    if (!first) first = r;
  }
  return first;
}

static int zl_cmp_u16(const void *a, const void *b) {
  uint16_t x = *(const uint16_t *)a, y = *(const uint16_t *)b;
  return x < y ? -1 : x > y;
}

/* The RRs of the zone, one that it holds twice counted once: the number of RRs zone_image_freeze() keeps.  It has a table of its own: a zone that comes by
 * transfer has no index here, and the chains of one that an IXFR changed are not whole (ixfr_chain_split()).  false: out of memory */
static bool zone_arena_count_rrs(const zone_arena_t *arena, size_t *out) {
  size_t size = 64, n = 0;
  while (size < arena->count * 2) size *= 2;
  uint64_t *tab = arena->count < UINT32_MAX ? calloc(size, sizeof(*tab)) : NULL;      /* the upper half of the hash << 32 | record + 1; 0 = empty */
  bool ok = tab != NULL;
  for (size_t i = 0; ok && i < arena->count; i++) {
    long_work_step();
    const dns_record_t *r = &arena->records[i];
    uint64_t h;
    if (!r->name) continue;
    if (!(ok = dns_record_same_hash(r, &h))) break;
    size_t s = h & (size - 1);
    for (; tab[s]; s = (s + 1) & (size - 1)) {
      const dns_record_t *o = &arena->records[(uint32_t)tab[s] - 1];
      if (tab[s] >> 32 == h >> 32 && dns_record_class(o) == dns_record_class(r) && compare_records(o, r, true)) break;
    }
    if (tab[s]) continue;
    tab[s] = (h >> 32) << 32 | (uint32_t)(i + 1);
    n++;
  }
  free(tab);
  *out = n;
  return ok;
}

/* max-records, max-records-per-type, max-types-per-name, max-zone-ttl (BIND 9.20: lib/dns/zone.c, rbtdb.c overmaxtype(), dns_rdataslab_fromrdataset(),
 * lib/dns/master.c DNS_MASTER_CHECKTTL).  Runs on the built zone (build_zone_index() done: the name hash chains are used to group the records of a
 * name).  Ordinary process code: it allocates, so it is for the load, never for a query. */
int zone_arena_check_limits(const zone_arena_t *arena, const zone_limits_t *lim, char *err, size_t errlen) {
  if (!arena || !arena->records || !lim) return 0;
  if (lim->max_records && arena->count > lim->max_records) {
    size_t n;                     /* (counted without the copies only here: a zone within the limit with them is within it without) */
    if (!zone_arena_count_rrs(arena, &n)) {
      snprintf(err, errlen, "out of memory counting the records of the zone (max-records %llu)", (unsigned long long)lim->max_records);
      return -1;
    }
    if (n > lim->max_records) {
      snprintf(err, errlen, "the zone has %zu records, more than max-records %llu", n, (unsigned long long)lim->max_records);
      return -1;
    }
  }
  if (lim->max_zone_ttl) {
    for (size_t i = 0; i < arena->count; i++) {
      long_work_step();
      const dns_record_t *r = &arena->records[i];
      if (r->ttl_value > lim->max_zone_ttl) {
        snprintf(err, errlen, "'%.200s' %.16s has TTL %u, which exceeds the configured max-zone-ttl %u", r->name ? r->name : "?",
                 r->type ? r->type : "", r->ttl_value, lim->max_zone_ttl);
        return -1;
      }
    }
  }
  if ((!lim->max_per_type && !lim->max_types_per_name) || !arena->hash_table || arena->hash_size == 0) return 0;
  uint16_t *types = NULL;
  size_t types_cap = 0;
  int rc = 0;
  for (size_t i = 0; i < arena->count && rc == 0; i++) {
    long_work_step();
    const dns_record_t *r = &arena->records[i];
    if (!r->name) continue;
    size_t n = 0;
    bool first = true;
    for (int j = *zone_arena_slot(arena, r->name); j != -1; j = arena->records[j].next_record) {
      const dns_record_t *o = &arena->records[j];
      if (!o->name || !domain_names_match_ci(o->name, r->name)) continue;
      if ((size_t)j < i) { first = false; break; }   /* this name was grouped when its first record was visited */
      if (n == types_cap) {
        size_t nc = types_cap ? types_cap * 2 : 64;
        uint16_t *nt = realloc(types, nc * sizeof(*types));
        if (!nt) { rc = -2; break; }
        types = nt;
        types_cap = nc;
      }
      types[n++] = o->type_code;
    }
    if (rc != 0) break;
    if (!first) continue;
    qsort(types, n, sizeof(*types), zl_cmp_u16);
    size_t ntypes = 0;
    for (size_t k = 0; k < n;) {
      size_t e = k;
      while (e < n && types[e] == types[k]) e++;
      ntypes++;
      if (lim->max_per_type && e - k > lim->max_per_type) {
        snprintf(err, errlen, "'%.200s' has %zu records of type %u, more than max-records-per-type %u", r->name, e - k,
                 (unsigned)types[k], lim->max_per_type);
        rc = -1;
      }
      k = e;
    }
    if (rc == 0 && lim->max_types_per_name && ntypes > lim->max_types_per_name) {
      snprintf(err, errlen, "'%.200s' has %zu record types, more than max-types-per-name %u", r->name, ntypes, lim->max_types_per_name);
      rc = -1;
    }
  }
  free(types);
  if (rc == -2) snprintf(err, errlen, "out of memory checking the limits of the zone");
  return rc == 0 ? 0 : -1;
}

int zone_arena_check_soa_set(const zone_arena_t *arena, const char *zone, char *err, size_t errlen) {
  if (!arena || !arena->records || !zone) return 0;
  size_t nsoa = 0;
  bool restricted = false, signed_zone = false;
  uint32_t serial = 0;
  const dns_record_t *first = NULL;
  for (size_t i = 0; i < arena->count; i++) {
    long_work_step();
    const dns_record_t *r = &arena->records[i];
    if (r->type_code == 46 || r->type_code == 48 || r->type_code == 47 || r->type_code == 50) signed_zone = true;
    if (r->type_code != 6 || !r->name || !domain_names_match_ci(r->name, zone)) continue;
    uint32_t s;
    if (!dns_record_soa_serial(r, &s)) continue;
    if (first && compare_records(first, r, true)) continue;      /* the same RR again is one RR (RFC 2181 section 5) */
    if (nsoa++ == 0) {
      first = r;
      serial = s;
    } else if (s != serial) {
      snprintf(err, errlen, "the SOA records of zone '%s' have different serials (%u and %u); a zone has one serial (RFC 2181 §6.1)",
               zone, serial, s);
      return -1;
    }
    if (dns_record_is_restricted(r)) restricted = true;
  }
  if ((restricted || nsoa > 1) && signed_zone) {
    snprintf(err, errlen, "zone '%s' holds DNSSEC records and several or restricted SOA records (location, time stamp, tag); "
             "the signature of the SOA RRset would not hold for every client", zone);
    return -1;
  }
  return 0;
}

/* BIND 9.20 dns_zone_cdscheck() (lib/dns/zone.c), on the RDATA in wire form: a CDS delete signal is the 5 zero octets of "0 0 0 00", a CDNSKEY
 * one the 5 octets 00 00 03 00 00 of "0 3 0 AA==" (RFC 8078 section 4, with erratum 5049); any other record names its algorithm (CDS octet 2,
 * CDNSKEY octet 3, RFC 7344 section 3.1 / 3.2).  The rules: RFC 8078 section 4 "The contents of the CDS or CDNSKEY RRset MUST contain one RR and
 * only contain the exact fixed values"; RFC 7344 section 4.1 Continuity "MUST NOT break the current delegation if applied to DS RRset" (a DS of an
 * algorithm the zone has no DNSKEY of cannot be validated, RFC 4035 section 2.2). */
int zone_arena_check_cds(const zone_arena_t *arena, const char *zone, unsigned *deprecated, char *err, size_t errlen) {
  if (deprecated) *deprecated = 0;
  if (!arena || !arena->records || !zone) return 0;
  bool any = false;
  for (size_t i = 0; i < arena->count && !any; i++) {
    long_work_step();
    const dns_record_t *r = &arena->records[i];
    any = (r->type_code == 59 || r->type_code == 60) && r->name && domain_names_match_ci(r->name, zone);
  }
  if (!any) return 0;
  uint8_t *buf = malloc(65535);
  if (!buf) {
    snprintf(err, errlen, "out of memory checking the CDS and CDNSKEY records of zone '%s'", zone);
    return -2;
  }
  uint8_t keyalg[32] = { 0 }, alg[2][32] = { { 0 } };   /* bit sets of the 256 algorithms: DNSKEY, CDS, CDNSKEY */
  bool del[2] = { false, false }, other[2] = { false, false };
  unsigned dep = 0;
  static const uint8_t cds_delete[5] = { 0, 0, 0, 0, 0 }, cdnskey_delete[5] = { 0, 0, 3, 0, 0 };
  for (size_t i = 0; i < arena->count; i++) {
    long_work_step();
    const dns_record_t *r = &arena->records[i];
    if ((r->type_code != 48 && r->type_code != 59 && r->type_code != 60) || !r->name || !domain_names_match_ci(r->name, zone)) continue;
    long n = dns_record_canonical_rdata(r, buf, 65535);
    if (n < 4) continue;     /* (RDATA that cannot be written is dropped by zone_arena_drop_unencodable(); the structure check refuses a short one) */
    if (r->type_code == 48) {
      keyalg[buf[3] >> 3] |= (uint8_t)(1u << (buf[3] & 7));
      continue;
    }
    const int k = r->type_code == 59 ? 0 : 1;
    if (n == 5 && memcmp(buf, k == 0 ? cds_delete : cdnskey_delete, 5) == 0) {
      del[k] = true;
      continue;
    }
    const uint8_t a = buf[k == 0 ? 2 : 3];
    other[k] = true;
    alg[k][a >> 3] |= (uint8_t)(1u << (a & 7));
    if (k == 0 && buf[3] == 1) dep |= ZONE_CDS_DEPRECATED_SHA1;
    if (k == 0 && buf[3] == 3) dep |= ZONE_CDS_DEPRECATED_GOST;
  }
  free(buf);
  if (deprecated) *deprecated = dep;
  for (int k = 0; k < 2; k++) {
    const char *t = k == 0 ? "CDS" : "CDNSKEY";
    if (del[k] && other[k]) {
      snprintf(err, errlen, "CDS/CDNSKEY consistency checks failed: the %s RRset of zone '%s' holds the delete signal (\"%s\") and other records; "
               "the delete signal is the only record of its RRset (RFC 8078 section 4)", t, zone, k == 0 ? "0 0 0 00" : "0 3 0 AA==");
      return -1;
    }
    for (unsigned a = 0; a < 256; a++) {
      if (!(alg[k][a >> 3] & (1u << (a & 7))) || (keyalg[a >> 3] & (1u << (a & 7)))) continue;
      snprintf(err, errlen, "CDS/CDNSKEY consistency checks failed: a %s record of zone '%s' has algorithm %u, which no DNSKEY record of the "
               "zone has; the DS RRset it asks for would break the delegation (RFC 7344 section 4.1)", t, zone, a);
      return -1;
    }
  }
  return 0;
}
