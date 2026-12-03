#include "dns_cidr.h"
#include <string.h>
#include <stdlib.h>
#ifdef _WIN32
#include <stdio.h>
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
#include "dns_log.h"
#endif

static void compute_mask(uint8_t *mask, int prefix, int total_bytes) {
    memset(mask, 0, 16);
    for (int i = 0; i < total_bytes; i++) {
        int bits = prefix - (i * 8);
        if (bits >= 8) {
            mask[i] = 0xFF;
        } else if (bits > 0) {
            mask[i] = (uint8_t)((0xFF << (8 - bits)) & 0xFF);
        } else {
            mask[i] = 0x00;
        }
    }
}

bool cidr_entry_parse(cidr_entry_t *entry, const char *cidr_str) {
    if (!entry) return false;
    memset(entry, 0, sizeof(*entry));
    if (!cidr_str || !*cidr_str) return false;

    if (strcmp(cidr_str, "any") == 0 || strcmp(cidr_str, "any;") == 0) {
        entry->valid = true;
        entry->is_any = true;
        return true;
    }

    char cidr_copy[256];
    strncpy(cidr_copy, cidr_str, sizeof(cidr_copy) - 1);
    cidr_copy[sizeof(cidr_copy) - 1] = '\0';
    char *slash = strchr(cidr_copy, '/');
    int prefix = -1;
    if (slash) {
        *slash = '\0';
        char *endptr = NULL;
        long val = 0;
        /* digits only: strtol would also take leading space, '+' and '-' */
        if (slash[1] >= '0' && slash[1] <= '9') val = strtol(slash + 1, &endptr, 10);
        if (!endptr || *endptr != '\0' || val > 128) {
            syslog(LOG_WARNING, "[Config] Invalid CIDR prefix in ACL entry: '%s' (rejecting, no match)", cidr_str);
            return false;
        }
        prefix = (int)val;
    }

    struct in_addr addr4;
    struct in6_addr addr6;
    if (inet_pton(AF_INET, cidr_copy, &addr4) == 1) {
        if (prefix == -1) prefix = 32;
        if (prefix > 32) return false;

        entry->valid = true;
        entry->is_any = false;
        entry->family = AF_INET;
        entry->prefix = (uint8_t)prefix;
        memcpy(entry->addr, &addr4.s_addr, 4);
        compute_mask(entry->mask, prefix, 4);
        return true;
    } else if (inet_pton(AF_INET6, cidr_copy, &addr6) == 1) {
        if (prefix == -1) prefix = 128;

        entry->valid = true;
        entry->is_any = false;
        entry->family = AF_INET6;
        entry->prefix = (uint8_t)prefix;
        memcpy(entry->addr, &addr6.s6_addr, 16);
        compute_mask(entry->mask, prefix, 16);
        return true;
    }

    return false;
}

bool cidr_entry_match(const cidr_entry_t *net, int family, const uint8_t *addr_bytes) {
    if (!net || !net->valid) return false;
    if (net->is_any) return true;
    if (!addr_bytes || net->family != family) return false;

    if (family == AF_INET) {
        uint32_t a, b, m;
        memcpy(&a, addr_bytes, 4);
        memcpy(&b, net->addr, 4);
        memcpy(&m, net->mask, 4);
        return (a & m) == (b & m);
    } else if (family == AF_INET6) {
        for (int i = 0; i < 16; i++) {
            uint8_t m = net->mask[i];
            if (m == 0) break;
            if ((addr_bytes[i] & m) != (net->addr[i] & m)) return false;
        }
        return true;
    }
    return false;
}

bool cidr_entry_match_sockaddr(const cidr_entry_t *net, const struct sockaddr_storage *sa_ptr) {
    if (!net || !net->valid || !sa_ptr) return false;
    if (net->is_any) return true;

    const struct sockaddr *sa = (const struct sockaddr *)sa_ptr;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa_ptr;
        return cidr_entry_match(net, AF_INET, (const uint8_t *)&sin->sin_addr.s_addr);
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa_ptr;
        return cidr_entry_match(net, AF_INET6, (const uint8_t *)&sin6->sin6_addr.s6_addr);
    }
    return false;
}

bool cidr_entry_match_str(const cidr_entry_t *net, const char *addr_str) {
    if (!net || !net->valid || !addr_str || !*addr_str) return false;
    if (net->is_any) return true;

    uint8_t a[16];
    const int fam = ip_text_parse(addr_str, a);
    return fam != 0 && cidr_entry_match(net, fam, a);
}

/* ---- the text of an address without sprintf (audit L19: inet_ntop6() formats each 16-bit group with sprintf(), and that was a sixth of
 * a worker's time for IPv6 clients) ----
 * The algorithm of inet_ntop() of FreeBSD libc and glibc (both ISC, lib/libc/inet/inet_ntop.c), step for step, so the text is the same
 * byte for byte (tests/test_cidr.c compares the two over the edge cases and a million random addresses):
 *   - groups in lowercase hex without leading zeros;
 *   - the longest run of two or more zero groups is "::", the first of equal runs (RFC 5952 §4.2.1-4.2.3; a single zero group is "0");
 *   - "::a.b.c.d" for ::/96 with a run of six (an IPv4-compatible address) and "::ffff:a.b.c.d" for ::ffff:0:0/96 (IPv4-mapped,
 *     RFC 5952 §5); the ISC code also names a run of seven with a last group other than 1, a case its loop never reaches (word 6 is in
 *     the run), so it is not written here either.
 * No scope id: inet_ntop() takes the 16 octets of sin6_addr only. */
static const char k_hex[16] = { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f' };

static char *ip4_text(const uint8_t *b, char *p) {
    for (int i = 0; i < 4; i++) {
        unsigned v = b[i];
        if (v >= 100) {
            *p++ = (char)('0' + v / 100);
            v %= 100;
            *p++ = (char)('0' + v / 10);
            *p++ = (char)('0' + v % 10);
        } else if (v >= 10) {
            *p++ = (char)('0' + v / 10);
            *p++ = (char)('0' + v % 10);
        } else {
            *p++ = (char)('0' + v);
        }
        if (i < 3) *p++ = '.';
    }
    return p;
}

size_t ip_text(int af, const void *addr, char dst[IP_TEXT_SIZE]) {
    const uint8_t *b = (const uint8_t *)addr;
    char *p = dst;
    if (af == AF_INET) {
        p = ip4_text(b, p);
        *p = '\0';
        return (size_t)(p - dst);
    }
    if (af != AF_INET6) {
        dst[0] = '\0';
        return 0;
    }
    unsigned w[8];
    for (int i = 0; i < 8; i++) w[i] = (unsigned)b[2 * i] << 8 | b[2 * i + 1];
    int best_base = -1, best_len = 0, cur_base = -1, cur_len = 0;
    for (int i = 0; i < 8; i++) {
        if (w[i] == 0) {
            if (cur_base == -1) {
                cur_base = i;
                cur_len = 1;
            } else {
                cur_len++;
            }
        } else if (cur_base != -1) {
            if (best_base == -1 || cur_len > best_len) {
                best_base = cur_base;
                best_len = cur_len;
            }
            cur_base = -1;
        }
    }
    if (cur_base != -1 && (best_base == -1 || cur_len > best_len)) {
        best_base = cur_base;
        best_len = cur_len;
    }
    if (best_base != -1 && best_len < 2) best_base = -1;
    for (int i = 0; i < 8; i++) {
        if (best_base != -1 && i >= best_base && i < best_base + best_len) {
            if (i == best_base) *p++ = ':';
            continue;
        }
        if (i != 0) *p++ = ':';
        if (i == 6 && best_base == 0 && (best_len == 6 || (best_len == 5 && w[5] == 0xffff))) {
            p = ip4_text(b + 12, p);
            *p = '\0';
            return (size_t)(p - dst);
        }
        const unsigned v = w[i];
        if (v >= 0x1000) *p++ = k_hex[v >> 12];
        if (v >= 0x100) *p++ = k_hex[(v >> 8) & 0xf];
        if (v >= 0x10) *p++ = k_hex[(v >> 4) & 0xf];
        *p++ = k_hex[v & 0xf];
    }
    if (best_base != -1 && best_base + best_len == 8) *p++ = ':';
    *p = '\0';
    return (size_t)(p - dst);
}

/* The client address this thread last made text of (client_ip_text()): ip_text_parse() of that text gives the octets back without
 * parsing.  One entry per thread; text equality makes it exact (the text of an address parses back to the same family and octets: an
 * IPv6 text always has a ':', so inet_pton(AF_INET) never takes it first). */
static _Thread_local struct {
    int family;                 /* 0: none */
    uint8_t addr[16];
    char text[IP_TEXT_SIZE];
} t_client_text;

bool client_ip_note(const void *sa) {
    const struct sockaddr *s = (const struct sockaddr *)sa;
    const void *a = NULL;
    size_t alen = 0;
    if (s && s->sa_family == AF_INET) {
        a = &((const struct sockaddr_in *)sa)->sin_addr;
        alen = 4;
    } else if (s && s->sa_family == AF_INET6) {
        a = &((const struct sockaddr_in6 *)sa)->sin6_addr;
        alen = 16;
    }
    if (!a) return false;
    if (t_client_text.family == s->sa_family && memcmp(t_client_text.addr, a, alen) == 0) return true;   /* (the text is that address's already) */
    (void)ip_text(s->sa_family, a, t_client_text.text);
    memcpy(t_client_text.addr, a, alen);
    t_client_text.family = s->sa_family;
    return true;
}

size_t client_ip_text(const void *sa, char dst[IP_TEXT_SIZE]) {
    if (!client_ip_note(sa)) {
        dst[0] = '\0';
        return 0;
    }
    const size_t n = strlen(t_client_text.text);
    memcpy(dst, t_client_text.text, n + 1);
    return n;
}

int ip_text_parse(const char *ip, uint8_t out[16]) {
    if (!ip) return 0;
    if (t_client_text.family != 0 && ip[0] == t_client_text.text[0] && strcmp(ip, t_client_text.text) == 0) {
        memcpy(out, t_client_text.addr, t_client_text.family == AF_INET ? 4 : 16);
        return t_client_text.family;
    }
    if (inet_pton(AF_INET, ip, out) == 1) return AF_INET;
    if (inet_pton(AF_INET6, ip, out) == 1) return AF_INET6;
    return 0;
}

acl_entry_t *acl_list_parse(char **acl_list, int count) {
    if (!acl_list || count <= 0) return NULL;
    acl_entry_t *entries = calloc(count, sizeof(acl_entry_t));
    if (!entries) return NULL;
    for (int i = 0; i < count; i++) {
        char *rule = acl_list[i];
        if (!rule) continue;
        bool is_deny = (rule[0] == '!');
        const char *target = is_deny ? rule + 1 : rule;
        entries[i].is_deny = is_deny;
        cidr_entry_parse(&entries[i].cidr, target);
    }
    return entries;
}
