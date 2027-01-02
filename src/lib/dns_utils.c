#include "dns_utils.h"
#include "dns_wire.h"
#include <ctype.h>

_Atomic bool g_capsicum_enabled = false;

bool split_path_for_openat(const char *path, char *dir_out,
                          size_t dir_out_sz, char *base_out,
                          size_t base_out_sz) {
  if (!path || !*path)
    return false;
  size_t plen = strlen(path);
  if (plen >= PATH_MAX)
    return false;
  const char *slash = strrchr(path, '/');
#ifdef _WIN32
  if (!slash) slash = strrchr(path, '\\');
#endif
  if (!slash) {
    if (strlen(path) >= base_out_sz)
      return false;
    if (snprintf(dir_out, dir_out_sz, ".") >= (int)dir_out_sz)
      return false;
    memcpy(base_out, path, plen + 1);
  } else {
    size_t dir_len = (size_t)(slash - path);
    if (dir_len == 0)
      dir_len = 1;
    if (dir_len >= dir_out_sz)
      return false;
    memcpy(dir_out, path, dir_len);
    dir_out[dir_len] = '\0';
    const char *base = slash + 1;
    size_t base_len = strlen(base);
    if (base_len == 0 || base_len >= base_out_sz)
      return false;
    memcpy(base_out, base, base_len + 1);
  }
  if (strcmp(base_out, "..") == 0 || strcmp(base_out, ".") == 0)
    return false;
#ifdef _WIN32
  if (strstr(base_out, "\\") != NULL)
    return false;
#endif
  return true;
}

bool is_meta_rrtype(uint16_t type_code) {
    switch (type_code) {
        case 41:  /* OPT */
        case 128: /* NXNAME (RFC 9824) */
        case 249: /* TKEY */
        case 250: /* TSIG */
        case 251: /* IXFR */
        case 252: /* AXFR */
        case 253: /* MAILB */
        case 254: /* MAILA */
        case 255: /* ANY */
            return true;
        default:
            return false;
    }
}

/* The mnemonics the zone parsers and dag accept, sorted by strcmp() (ASCII) order so that type_code_upper() can bisect: one more row
 * goes in its place, not at the end.  TYPE_NAMES below (sorted by code) is the reverse direction; a unit test checks that the two
 * tables agree and verify_type_names_sorted() checks the order at start-up.  Each row is a name with its code, no heap, no state. */
typedef struct { const char *name; uint16_t code; } type_mnemonic_t;
static const type_mnemonic_t TYPE_MNEMONICS[] = {
    {"A", 1},
    {"A6", 38},
    {"AAAA", 28},
    {"AFSDB", 18},
    {"AMTRELAY", 260},
    {"ANY", 255},
    {"APL", 42},
    {"ATMA", 34},
    {"AVC", 258},
    {"AXFR", 252},
    {"BRID", 68},
    {"CAA", 257},
    {"CDNSKEY", 60},
    {"CDS", 59},
    {"CERT", 37},
    {"CNAME", 5},
    {"CSYNC", 62},
    {"DELEG", 61440},
    {"DELEGPARAM", 54},
    {"DHCID", 49},
    {"DLV", 32769},
    {"DNAME", 39},
    {"DNSKEY", 48},
    {"DOA", 259},
    {"DS", 43},
    {"DSYNC", 66},
    {"EID", 31},
    {"EUI48", 108},
    {"EUI64", 109},
    {"GID", 102},
    {"GPOS", 27},
    {"HHIT", 67},
    {"HINFO", 13},
    {"HIP", 55},
    {"HTTPS", 65},
    {"IPSECKEY", 45},
    {"ISDN", 20},
    {"IXFR", 251},
    {"KEY", 25},
    {"KX", 36},
    {"L32", 105},
    {"L64", 106},
    {"LOC", 29},
    {"LP", 107},
    {"MAILA", 254},
    {"MAILB", 253},
    {"MB", 7},
    {"MD", 3},
    {"MF", 4},
    {"MG", 8},
    {"MINFO", 14},
    {"MR", 9},
    {"MX", 15},
    {"NAPTR", 35},
    {"NID", 104},
    {"NIMLOC", 32},
    {"NINFO", 56},
    {"NS", 2},
    {"NSAP", 22},
    {"NSAP-PTR", 23},
    {"NSEC", 47},
    {"NSEC3", 50},
    {"NSEC3PARAM", 51},
    {"NULL", 10},
    {"NXNAME", 128},
    {"NXT", 30},
    {"OPENPGPKEY", 61},
    {"OPT", 41},
    {"PTR", 12},
    {"PX", 26},
    {"RESINFO", 261},
    {"RKEY", 57},
    {"RP", 17},
    {"RRSIG", 46},
    {"RT", 21},
    {"SIG", 24},
    {"SINK", 40},
    {"SMIMEA", 53},
    {"SOA", 6},
    {"SPF", 99},
    {"SRV", 33},
    {"SSHFP", 44},
    {"SVCB", 64},
    {"TA", 32768},
    {"TALINK", 58},
    {"TKEY", 249},
    {"TLSA", 52},
    {"TSIG", 250},
    {"TXT", 16},
    {"UID", 101},
    {"UINFO", 100},
    {"UNSPEC", 103},
    {"URI", 256},
    {"WALLET", 262},
    {"WKS", 11},
    {"X25", 19},
    {"ZONEMD", 63},
};
#define TYPE_MNEMONICS_N (sizeof(TYPE_MNEMONICS) / sizeof(TYPE_MNEMONICS[0]))

/* type_str は大文字の綴り。get_type_code() から呼ぶ */
static uint16_t type_code_upper(const char *type_str) {
  if (strncmp(type_str, "TYPE", 4) == 0) {
    /* RFC 3597 5 generic TYPEnnn: no table row starts with "TYPE", so a bad number is simply 0 */
    char *endptr;
    long tval = strtol(type_str + 4, &endptr, 10);
    /* the first character must be a digit: strtol alone also takes "TYPE+1" and "TYPE 1" */
    if (isdigit((unsigned char)type_str[4]) && *endptr == '\0' && tval > 0 && tval <= 65535) {
      return (uint16_t)tval;
    }
    return 0;
  }
  size_t lo = 0, hi = TYPE_MNEMONICS_N;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    int c = strcmp(type_str, TYPE_MNEMONICS[mid].name);
    if (c == 0)
      return TYPE_MNEMONICS[mid].code;
    if (c < 0)
      hi = mid;
    else
      lo = mid + 1;
  }
  return 0;
}

size_t dns_type_mnemonic_count(void) { return TYPE_MNEMONICS_N; }

const char *dns_type_mnemonic_at(size_t i, uint16_t *code) {
  if (i >= TYPE_MNEMONICS_N)
    return NULL;
  if (code)
    *code = TYPE_MNEMONICS[i].code;
  return TYPE_MNEMONICS[i].name;
}

/* RR 型のニーモニックは大文字小文字を区別しない (RFC 1035 §2.3.3, §5.1。BIND/NSD も同じ)。
 * 最長のニーモニックより長い文字列は既知の型ではない (TYPE65535 も収まる長さ)。 */
uint16_t get_type_code(const char *type_str) {
  if (!type_str)
    return 0;
  char upper[24];
  size_t i = 0;
  for (; type_str[i] != '\0'; i++) {
    if (i + 1 >= sizeof(upper))
      return 0;
    upper[i] = (char)toupper((unsigned char)type_str[i]);
  }
  upper[i] = '\0';
  return type_code_upper(upper);
}

char *get_base_dir(const char *path) {
    if (!path) return NULL;
    const char *slash = strrchr(path, '/');
    if (!slash) return strdup(".");
    size_t len = slash - path;
    if (len == 0) len = 1; // "/"
    char *base = malloc(len + 1);
    if (!base) return NULL;
    memcpy(base, path, len);
    base[len] = '\0';
    return base;
}

typedef struct { uint16_t type; const char *name; } type_name_entry_t;
static const type_name_entry_t TYPE_NAMES[] = {
    {1, "A"},
    {2, "NS"},
    {3, "MD"},
    {4, "MF"},
    {5, "CNAME"},
    {6, "SOA"},
    {7, "MB"},
    {8, "MG"},
    {9, "MR"},
    {10, "NULL"},
    {11, "WKS"},
    {12, "PTR"},
    {13, "HINFO"},
    {14, "MINFO"},
    {15, "MX"},
    {16, "TXT"},
    {17, "RP"},
    {18, "AFSDB"},
    {19, "X25"},
    {20, "ISDN"},
    {21, "RT"},
    {22, "NSAP"},
    {23, "NSAP-PTR"},
    {24, "SIG"},
    {25, "KEY"},
    {26, "PX"},
    {27, "GPOS"},
    {28, "AAAA"},
    {29, "LOC"},
    {30, "NXT"},
    {31, "EID"},
    {32, "NIMLOC"},
    {33, "SRV"},
    {34, "ATMA"},
    {35, "NAPTR"},
    {36, "KX"},
    {37, "CERT"},
    {38, "A6"},
    {39, "DNAME"},
    {40, "SINK"},
    {41, "OPT"},
    {42, "APL"},
    {43, "DS"},
    {44, "SSHFP"},
    {45, "IPSECKEY"},
    {46, "RRSIG"},
    {47, "NSEC"},
    {48, "DNSKEY"},
    {49, "DHCID"},
    {50, "NSEC3"},
    {51, "NSEC3PARAM"},
    {52, "TLSA"},
    {53, "SMIMEA"},
    {54, "DELEGPARAM"},
    {55, "HIP"},
    {56, "NINFO"},
    {57, "RKEY"},
    {58, "TALINK"},
    {59, "CDS"},
    {60, "CDNSKEY"},
    {61, "OPENPGPKEY"},
    {62, "CSYNC"},
    {63, "ZONEMD"},
    {64, "SVCB"},
    {65, "HTTPS"},
    {66, "DSYNC"},
    {67, "HHIT"},
    {68, "BRID"},
    {99, "SPF"},
    {100, "UINFO"},
    {101, "UID"},
    {102, "GID"},
    {103, "UNSPEC"},
    {104, "NID"},
    {105, "L32"},
    {106, "L64"},
    {107, "LP"},
    {108, "EUI48"},
    {109, "EUI64"},
    {128, "NXNAME"},
    {249, "TKEY"},
    {250, "TSIG"},
    {251, "IXFR"},
    {252, "AXFR"},
    {253, "MAILB"},
    {254, "MAILA"},
    {255, "ANY"},
    {256, "URI"},
    {257, "CAA"},
    {258, "AVC"},
    {259, "DOA"},
    {260, "AMTRELAY"},
    {261, "RESINFO"},
    {262, "WALLET"},
    {32768, "TA"},
    {32769, "DLV"},
    {61440, "DELEG"},
};

static const char *lookup_type_name(uint16_t type) {
    int left = 0;
    int right = sizeof(TYPE_NAMES) / sizeof(TYPE_NAMES[0]) - 1;
    while (left <= right) {
        int mid = left + (right - left) / 2;
        if (TYPE_NAMES[mid].type == type) {
            return TYPE_NAMES[mid].name;
        }
        if (TYPE_NAMES[mid].type < type) {
            left = mid + 1;
        } else {
            right = mid - 1;
        }
    }
    return NULL;
}

const char *format_type_name(uint16_t type, char *buf, size_t buf_size) {
    const char *n = lookup_type_name(type);
    if (n) return n;
    snprintf(buf, buf_size, "TYPE%u", type);
    return buf;
}

const char *dns_class_text(uint16_t qclass, char *buf, size_t buf_size) {
    switch (qclass) {
        case 1: return "IN";       /* RFC 1035 3.2.4 */
        case 3: return "CH";
        case 4: return "HS";
        case 254: return "NONE";   /* RFC 2136 2.4 */
        case 255: return "ANY";    /* RFC 1035 3.2.5 (QCLASS *) */
        default:
            snprintf(buf, buf_size, "CLASS%u", (unsigned)qclass);   /* RFC 3597 5 */
            return buf;
    }
}

const char *dns_class_literal(uint16_t qclass) {
  switch (qclass) {
    case 1:   return "IN";
    case 4:   return "HS";
    case 254: return "NONE";
    case 255: return "ANY";
    default:  return "CH";
  }
}

const char *dns_rcode_name(unsigned rcode) {
  static const char *const names[] = {"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED",
                                      "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE"};
  return rcode < sizeof(names) / sizeof(names[0]) ? names[rcode] : "RCODE";
}

/* R5-A: the one list of TSIG error names (the RCODE space beyond 15: RFC 8945 §3 "Error" field and the IANA DNS RCODEs registry, RFC 6895 §2.3):
 * 16 BADSIG, 17 BADKEY, 18 BADTIME (RFC 8945 §5.2), 22 BADTRUNC (RFC 8945 §5.2.2.1), and 19 BADMODE, 20 BADNAME, 21 BADALG of the TKEY
 * RFC 2930 §2.6.  NULL for the rest, NOERROR (0) included: the callers keep their own words for those (dag prints the RCODE name,
 * the ACL log says FORMERR, NOTIFY says "malformed TSIG"). */
const char *dns_tsig_error_name(uint16_t err) {
  switch (err) {
  case 16: return "BADSIG";
  case 17: return "BADKEY";
  case 18: return "BADTIME";
  case 19: return "BADMODE";
  case 20: return "BADNAME";
  case 21: return "BADALG";
  case 22: return "BADTRUNC";
  default: return NULL;
  }
}

const char *dns_type_to_string(uint16_t type_code) {
    const char *n = lookup_type_name(type_code);
    if (n) return n;
    static _Thread_local char buf[32];
    snprintf(buf, sizeof(buf), "TYPE%u", type_code);
    return buf;
}

int hex_char_to_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

__attribute__((constructor))
static void verify_type_names_sorted(void) {
    size_t n = sizeof(TYPE_NAMES) / sizeof(TYPE_NAMES[0]);
    for (size_t i = 1; i < n; i++) {
        if (TYPE_NAMES[i - 1].type >= TYPE_NAMES[i].type) {
            /* LCOV_EXCL_START */
            fprintf(stderr,
                "FATAL: TYPE_NAMES is not strictly sorted at index %zu (%u >= %u)\n",
                i, TYPE_NAMES[i - 1].type, TYPE_NAMES[i].type);
            abort();
            /* LCOV_EXCL_STOP */
        }
    }
    for (size_t i = 1; i < TYPE_MNEMONICS_N; i++) {
        if (strcmp(TYPE_MNEMONICS[i - 1].name, TYPE_MNEMONICS[i].name) >= 0) {
            /* LCOV_EXCL_START */
            fprintf(stderr, "FATAL: TYPE_MNEMONICS is not strictly sorted at index %zu (%s >= %s)\n", i, TYPE_MNEMONICS[i - 1].name,
                    TYPE_MNEMONICS[i].name);
            abort();
            /* LCOV_EXCL_STOP */
        }
    }
}

size_t hex_decode(const char *hex, uint8_t *out, size_t out_cap) {
    size_t out_len = 0;
    int high = -1;
    for (const char *h = hex; *h; h++) {
        int v = hex_char_to_val(*h);
        if (v < 0) continue; // 空白/コロン等の区切り文字は無視
        if (high < 0) { high = v; continue; }
        if (out_len >= out_cap) return (size_t)-1; // 出力先超過
        out[out_len++] = (uint8_t)((high << 4) | v);
        high = -1;
    }
    return out_len;
}

/* 名前を小文字化したワイヤ形式にし、各ラベルの先頭位置を labels[] に入れる。ラベル数 (ルートを除く)、失敗なら -1。 */
static int canonical_wire_labels(const char *name, uint8_t wire[256], const uint8_t *labels[128]) {
    long w = write_uncompressed_name_ext(wire, 0, 256, name, true);
    if (w <= 0) return -1;
    int n = 0;
    for (long p = 0; p < w && wire[p] != 0; p += 1 + wire[p]) {
        if (n >= 128) return -1;
        labels[n++] = &wire[p];
    }
    return n;
}

/* RFC 4034 §6.1: 右端のラベルから順に、各ラベルを符号なしの左詰めオクテット列として比較する
 * (オクテットが無い方が小さい、英大文字は小文字として扱う)。表示形式のエスケープ (\., \DDD) は
 * ワイヤ形式に直してから比べる。 */
int compare_canonical_name(const char *name1, const char *name2) {
    if (!name1 && !name2) return 0;
    if (!name1) return -1;
    if (!name2) return 1;

    /* 速い経路: エスケープを含まない名前は、テキストのラベルがそのままオクテット列。
     * (クエリ経路の二分探索で毎回呼ばれるので、ワイヤ形式への変換を避ける) */
    if (!strchr(name1, '\\') && !strchr(name2, '\\')) {
        int p1 = (int)strlen(name1), p2 = (int)strlen(name2);
        if (p1 > 0 && name1[p1 - 1] == '.') p1--;
        if (p2 > 0 && name2[p2 - 1] == '.') p2--;
        while (p1 > 0 || p2 > 0) {
            int d1 = p1 - 1, d2 = p2 - 1;
            while (d1 >= 0 && name1[d1] != '.') d1--;
            while (d2 >= 0 && name2[d2] != '.') d2--;
            if (p1 <= 0) return -1;  /* name1 のラベルが尽きた: 祖先が先 */
            if (p2 <= 0) return 1;
            int len1 = p1 - d1 - 1, len2 = p2 - d2 - 1;
            int min_len = len1 < len2 ? len1 : len2;
            for (int i = 0; i < min_len; i++) {
                unsigned char c1 = (unsigned char)name1[d1 + 1 + i];
                unsigned char c2 = (unsigned char)name2[d2 + 1 + i];
                if (c1 >= 'A' && c1 <= 'Z') c1 |= 0x20;
                if (c2 >= 'A' && c2 <= 'Z') c2 |= 0x20;
                if (c1 != c2) return (int)c1 - (int)c2;
            }
            if (len1 != len2) return len1 - len2;
            p1 = d1;
            p2 = d2;
        }
        return 0;
    }

    uint8_t w1[256], w2[256];
    const uint8_t *l1[128], *l2[128];
    int n1 = canonical_wire_labels(name1, w1, l1);
    int n2 = canonical_wire_labels(name2, w2, l2);
    if (n1 >= 0 && n2 >= 0) {
        for (int i1 = n1 - 1, i2 = n2 - 1; i1 >= 0 || i2 >= 0; i1--, i2--) {
            if (i1 < 0) return -1;
            if (i2 < 0) return 1;
            size_t len1 = l1[i1][0], len2 = l2[i2][0];
            int cmp = memcmp(l1[i1] + 1, l2[i2] + 1, len1 < len2 ? len1 : len2);
            if (cmp != 0) return cmp;
            if (len1 != len2) return len1 < len2 ? -1 : 1;
        }
        return 0;
    }
    /* 名前として不正なもの (ゾーンのロード時に弾かれる) は正当な名前の後ろに置き、
     * 不正なもの同士は文字列で比べる (qsort 用に全順序を保つ)。 */
    if (n1 < 0 && n2 < 0) return strcmp(name1, name2);
    return n1 < 0 ? 1 : -1;
}

bool serial_is_newer(uint32_t s1, uint32_t s2) {
    return ((int32_t)(s1 - s2)) > 0;
}

bool dns_path_is_valid_utf8(const unsigned char *p, size_t n) {
  size_t i = 0;
  while (i < n) {
    unsigned char c = p[i];
    if (c < 0x80) {
      if (c < 0x20 || c == 0x7F) return false;
      i++;
      continue;
    }
    uint32_t cp;
    size_t k;
    if (c >= 0xC2 && c <= 0xDF) { cp = c & 0x1Fu; k = 1; }
    else if (c >= 0xE0 && c <= 0xEF) { cp = c & 0x0Fu; k = 2; }
    else if (c >= 0xF0 && c <= 0xF4) { cp = c & 0x07u; k = 3; }
    else return false; /* continuation byte, 0xC0/0xC1 (overlong) or 0xF5.. */
    if (k > n - i - 1) return false; /* truncated sequence */
    for (size_t j = 1; j <= k; j++) {
      if ((p[i + j] & 0xC0) != 0x80) return false;
      cp = (cp << 6) | (p[i + j] & 0x3Fu);
    }
    static const uint32_t min_cp[] = {0, 0x80, 0x800, 0x10000};
    if (cp < min_cp[k] || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF) || (cp >= 0x80 && cp <= 0x9F))
      return false;
    i += k + 1;
  }
  return true;
}

const char *strchr_unescaped(const char *s, char c) {
    if (!s) return NULL;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p == '\\') {
            if (*(p + 1) == '\0') {
                break; // Trailing backslash at end of string
            }
            p++; // Skip escaped character
            continue;
        }
        if (*p == c) {
            return p;
        }
    }
    return NULL;
}

/* The size of the block the allocator really holds for p, which malloc()ed `asked` bytes: jemalloc (FreeBSD) rounds to a size class, glibc to 16 octets
 * plus a header.  The zone memory totals (D1a) count this, not what was asked for, so that memory-limit weighs what the process holds.  Where the
 * C library cannot say (Windows, an unknown libc) the answer is `asked` rounded up to 16. */
#if defined(__FreeBSD__)
#include <malloc_np.h>
#define DNS_ALLOC_USABLE(p) malloc_usable_size(p)
#elif defined(__linux__)
#include <malloc.h>
#define DNS_ALLOC_USABLE(p) malloc_usable_size((void *)(p))
#elif defined(__APPLE__)
#include <malloc/malloc.h>
#define DNS_ALLOC_USABLE(p) malloc_size(p)
#endif
size_t dns_alloc_size(const void *p, size_t asked) {
#ifdef DNS_ALLOC_USABLE
    if (p) {
        size_t u = DNS_ALLOC_USABLE(p);
        if (u >= asked) return u;
    }
#else
    (void)p;
#endif
    return (asked + 15) & ~(size_t)15;
}

/* 0.8: jemalloc (FreeBSD; 5.3.0 in 15.1) gives a new thread the arena that the fewest threads use: there are four for each CPU, and one when there is a single CPU.  When the last thread leaves an arena,
 * what is free in it is purged.  That is madvise(MADV_FREE): the arena keeps the addresses, and the pages count in the resident size until the kernel takes them.  What other threads free there
 * later is not purged by that.  Only a thread of this arena allocates from either again.  So threads that come and go, each for one piece of work, can leave the most that one of them needed in every
 * arena; those that share one leave it there only.  To be called before the first allocation of the thread */
#if defined(__FreeBSD__)
bool dns_arena_mine(unsigned *arena) {
    size_t n = sizeof(*arena);
    return mallctl("thread.arena", arena, &n, NULL, 0) == 0;
}
bool dns_arena_use(unsigned arena) { return mallctl("thread.arena", NULL, NULL, &arena, sizeof(arena)) == 0; }
bool dns_arena_make(unsigned *arena) {
    size_t n = sizeof(*arena);
    return mallctl("arenas.create", arena, &n, NULL, 0) == 0;
}
#else
bool dns_arena_mine(unsigned *arena) { (void)arena; return false; }
bool dns_arena_use(unsigned arena) { (void)arena; return false; }
bool dns_arena_make(unsigned *arena) { (void)arena; return false; }
#endif

/* ThreadSanitizer builds only: built-in suppressions (used without any TSAN_OPTIONS).  The system libcrypto is not built
 * with TSan, so the synchronization inside it (OpenSSL's run-once initialization and its atomics) is invisible, and an
 * interceptor it calls (bcmp, memcpy, ...) may be reported as a race; one such report came from two loader workers that
 * started SHA-256 at the same time.  called_from_lib silences only interceptors called from libcrypto: races in KariDNS's
 * own code are still reported.
 * FreeBSD's libthr is not instrumented either: it recycles the per-thread blocks of finished threads under its own lock, and
 * the memset that clears such a block for a new thread (an interceptor called from libthr.so.3, reached through HMAC() in
 * tsig_sign_packet() and tsig_check_request() the first time a thread uses OpenSSL) is reported as a write/write race with
 * the finished thread.  A plain OpenSSL program that runs HMAC() in 20 short-lived threads gets the same report, so it is
 * not a race on KariDNS data.  It has to be `race:` here: called_from_lib:libthr makes TSan ignore the pthread_mutex_*
 * calls that libc makes through libthr, and it then reports "double lock of a mutex" in syslog() and flockfile().  A
 * `race:` suppression hides only a report that has a libthr.so frame in one of its stacks, i.e. an access made by libthr
 * itself. */
#if defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define KARIDNS_TSAN_BUILD 1
#endif
#endif
#if defined(__SANITIZE_THREAD__)
#define KARIDNS_TSAN_BUILD 1
#endif
#ifdef KARIDNS_TSAN_BUILD
const char *__tsan_default_suppressions(void);
const char *__tsan_default_suppressions(void) {
    return "called_from_lib:libcrypto.so\n"
           "race:libthr.so\n";
}
#endif




#ifndef _WIN32
/* ---- the files and names the server hands rights to (P1, P4, P5): used by karidns, karicheck and the tests ---- */
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>

#if defined(__FreeBSD__)
#define KARIDNS_OPEN_EXEC O_EXEC   /* opened for execution only; fexecve() runs this very file */
#else
#define KARIDNS_OPEN_EXEC O_RDONLY /* karicheck on a portable build: no O_EXEC / fexecve(); the checks are made on the open file all the same */
#endif

int exec_file_open_checked(const char *path, uid_t self, const char *what, const char *who, char *err, size_t errlen) {
  int fd = open(path, KARIDNS_OPEN_EXEC | O_CLOEXEC);
  if (fd < 0) {
    int e = errno;
    struct stat ps;
    if (e == EACCES && stat(path, &ps) == 0 && S_ISREG(ps.st_mode))
      snprintf(err, errlen, "%s '%s' is not executable by %s", what, path, who);
    else if ((e == EACCES || e == EISDIR) && stat(path, &ps) == 0 && !S_ISREG(ps.st_mode))
      snprintf(err, errlen, "%s '%s' is not a regular file", what, path);
    else
      snprintf(err, errlen, "%s '%s': %s", what, path, strerror(e));
    return -1;
  }
  struct stat st;
  if (fstat(fd, &st) != 0) {
    snprintf(err, errlen, "%s '%s': fstat: %s", what, path, strerror(errno));
    close(fd);
    return -1;
  }
  if (!S_ISREG(st.st_mode)) {
    snprintf(err, errlen, "%s '%s' is not a regular file", what, path);
    close(fd);
    return -1;
  }
  /* both findings are reported when both apply (karicheck shows them to the operator in one go) */
  size_t n = 0;
  if (errlen > 0) err[0] = '\0'; /* a zero-size buffer is never written */
  if (st.st_uid != 0 && st.st_uid != self)
    n += (size_t)snprintf(err, errlen, "%s '%s' is owned by uid %u; it must belong to root%s", what, path, (unsigned)st.st_uid,
                          self == 0 ? "" : " or to the user running karidns");
  if ((st.st_mode & (S_IWGRP | S_IWOTH)) && n < errlen)
    n += (size_t)snprintf(err + n, errlen - n, "%s%s '%s' is writable by group or others (mode %04o)", n ? "; " : "", what, path,
                          (unsigned)(st.st_mode & 07777));
  if (n) {
    close(fd);
    return -1;
  }
  return fd;
}

int exec_file_exec_fd(int fd, const char *path, char *const argv[], char *const envp[]) {
#if defined(__FreeBSD__)
  /* An O_EXEC descriptor cannot be read, so whether the file is a script (#!) is looked at through a second, read-only
   * open of the path: only this classification depends on the name (a misread binary is still executed through `fd`; a
   * misread script fails in its interpreter) */
  int rfd = open(path, O_RDONLY | O_CLOEXEC);
  unsigned char head[2] = { 0, 0 };
  bool script = rfd >= 0 && read(rfd, head, 2) == 2 && head[0] == '#' && head[1] == '!';
  if (rfd >= 0) close(rfd);
  if (script) {
    /* execve(2): the kernel hands a script's interpreter "/dev/fd/N", which exists only when fdescfs(4) is mounted, and the
     * interpreter must find the descriptor open: it is left open across the exec for this case only */
    char devfd[32];
    snprintf(devfd, sizeof(devfd), "/dev/fd/%d", fd);
    if (access(devfd, F_OK) != 0 || fcntl(fd, F_SETFD, 0) != 0) {
      execve(path, argv, envp);
      return -1;
    }
  }
  fexecve(fd, argv, envp);
#else
  (void)fd;
  execve(path, argv, envp);
#endif
  return -1;
}

bool store_dir_owner_ok(const struct stat *st, bool privileged, uid_t run_uid, uid_t self, char *why, size_t whylen) {
  if (privileged) {
    /* root starts the server and hands the directory to the user it runs as: it belongs to root or to that user, and nobody else can write in it */
    if (st->st_uid != 0 && run_uid != (uid_t)-1 && st->st_uid != run_uid) {
      snprintf(why, whylen, "belongs to user %u, neither root nor the user the server runs as", (unsigned)st->st_uid);
      return false;
    }
    if (st->st_uid != 0 && run_uid == (uid_t)-1 && st->st_uid != self) {
      snprintf(why, whylen, "belongs to user %u, neither root nor the user the server runs as", (unsigned)st->st_uid);
      return false;
    }
    if (st->st_mode & (S_IWGRP | S_IWOTH)) {
      snprintf(why, whylen, "can be written by group or others (mode %o): it must not be", (unsigned)(st->st_mode & 07777));
      return false;
    }
    return true;
  }
  if (st->st_uid != self) {
    snprintf(why, whylen, "belongs to user %u, not to the user the server runs as", (unsigned)st->st_uid);
    return false;
  }
  return true;
}

bool identity_names_root(const char *user, const char *group, char *err, size_t errlen) {
  /* review dns_utils.c [1]: the buffer of getpwnam_r / getgrnam_r grows on ERANGE (entry did not fit) up to 1 MiB; an entry that
   * does not fit even then is an error, not "no such user" (that would let root through unnoticed) */
  size_t blen = 16384;
  char *buf = malloc(blen);
  if (!buf) {
    snprintf(err, errlen, "out of memory looking up the user and the group");
    return true;
  }
  gid_t gid = (gid_t)-1;
  bool have_gid = false, gid_from_group = false;
  if (user) {
    struct passwd pw, *res = NULL;
    int rc;
    while ((rc = getpwnam_r(user, &pw, buf, blen, &res)) == ERANGE && blen < (1u << 20)) {
      char *nb = realloc(buf, blen * 2);
      if (!nb) break;
      buf = nb;
      blen *= 2;
    }
    if (rc == ERANGE) {
      snprintf(err, errlen, "the account entry of user '%s' is too large to read", user);
      free(buf);
      return true;
    }
    if (rc == 0 && res) {
      if (pw.pw_uid == 0) {
        snprintf(err, errlen, "user '%s' is uid 0: root is not accepted as the user to run as", user);
        free(buf);
        return true;
      }
      gid = pw.pw_gid;
      have_gid = true;
    }
  }
  if (group) {
    struct group gr, *res = NULL;
    int rc;
    while ((rc = getgrnam_r(group, &gr, buf, blen, &res)) == ERANGE && blen < (1u << 20)) {
      char *nb = realloc(buf, blen * 2);
      if (!nb) break;
      buf = nb;
      blen *= 2;
    }
    if (rc == ERANGE) {
      snprintf(err, errlen, "the entry of group '%s' is too large to read", group);
      free(buf);
      return true;
    }
    if (rc == 0 && res) {
      gid = gr.gr_gid;   /* the group named overrides the user's primary group */
      have_gid = gid_from_group = true;
    }
  }
  free(buf);
  if (have_gid && gid == 0) {
    if (gid_from_group)
      snprintf(err, errlen, "group '%s' is gid 0: the root group is not accepted as the group to run as", group);
    else
      snprintf(err, errlen, "user '%s' has the root group (gid 0) as its primary group: set a group, the root group is not "
                            "accepted as the group to run as", user);
    return true;
  }
  return false;
}
#endif

#ifndef _WIN32
/* ---- descriptors that come with a message (dns_utils.h) ---- */
#include <sys/socket.h>
#include <unistd.h>

int recv_take_rights(struct msghdr *mh, int *out, int cap) {
  int n = 0;
  for (struct cmsghdr *c = CMSG_FIRSTHDR(mh); c; c = CMSG_NXTHDR(mh, c)) {
    if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS || c->cmsg_len < CMSG_LEN(0)) continue;
    size_t k = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
    const unsigned char *end = (const unsigned char *)mh->msg_control + mh->msg_controllen;
    const unsigned char *data = (const unsigned char *)CMSG_DATA(c);
    size_t room = end > data ? (size_t)(end - data) / sizeof(int) : 0;
    if (k > room) k = room;
    for (size_t i = 0; i < k; i++) {
      int fd;
      memcpy(&fd, data + i * sizeof(int), sizeof(int));
      if (out && n < cap) out[n] = fd;
      else close(fd);
      n++;
    }
  }
  return n;
}
#endif
