/*
 * fuzz_ip_text.c - the address text of the query path (audit L19, dns_cidr.c ip_text(), client_ip_text(), ip_text_parse()) and the ACL
 * decisions made on it (dns_tsig_acl.c check_acl_bin(), dns_cidr.c cidr_entry_match_str()).
 *
 * The bytes are an address (byte 0: the family, then 4 or 16 octets), a client text and a list of CIDR rules.  Checked, aborting on a
 * difference:
 *   - ip_text() is inet_ntop() byte for byte, and its text parses back (inet_pton and ip_text_parse) to the same octets;
 *   - ip_text_parse() of any text is inet_pton(AF_INET) and then inet_pton(AF_INET6): with the thread's client set to the same address
 *     (the query path), to another one (a cold parse), and for texts that are no address;
 *   - check_acl_bin() and cidr_entry_match_str() decide the same for the client's text answered from the thread's client and parsed
 *     cold (inet_pton, the path before audit L19).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE   /* the fuzz object flags define it too */
#endif
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "../../dns_cidr.h"
#include "../../dns_config_parser.h"
#include "../../dns_tsig_acl.h"

void syslog(int priority, const char *format, ...) {
    (void)priority;
    (void)format;
}

int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)mode;
    (void)writable;
    return open(path, flags);
}

static int pton_pair(const char *t, uint8_t out[16]) {
    if (inet_pton(AF_INET, t, out) == 1) return AF_INET;
    if (inet_pton(AF_INET6, t, out) == 1) return AF_INET6;
    return 0;
}

/* ip_text_parse() of t agrees with inet_pton, cold and with the thread's client set to sa (NULL: none) */
static void check_parse(const char *t) {
    uint8_t a[16], b[16];
    memset(a, 0, sizeof(a));
    memset(b, 0, sizeof(b));
    const int fa = pton_pair(t, a);
    const int fb = ip_text_parse(t, b);
    if (fa != fb || (fa && memcmp(a, b, fa == AF_INET ? 4 : 16) != 0)) abort();
}

static void set_other_client(void) {
    struct sockaddr_in o;
    memset(&o, 0, sizeof(o));
    o.sin_family = AF_INET;
    o.sin_addr.s_addr = htonl(0xc0000263);
    (void)client_ip_note(&o);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 17) return 0;
    const int af = (data[0] & 1) ? AF_INET6 : AF_INET;
    const size_t alen = af == AF_INET ? 4 : 16;
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    ss.ss_family = (sa_family_t)af;
    if (af == AF_INET) memcpy(&((struct sockaddr_in *)&ss)->sin_addr, data + 1, 4);
    else memcpy(&((struct sockaddr_in6 *)&ss)->sin6_addr, data + 1, 16);
    const uint8_t *addr = af == AF_INET ? (const uint8_t *)&((struct sockaddr_in *)&ss)->sin_addr : ((struct sockaddr_in6 *)&ss)->sin6_addr.s6_addr;

    /* the text of the address */
    char mine[IP_TEXT_SIZE], ref[INET6_ADDRSTRLEN];
    const size_t n = ip_text(af, addr, mine);
    if (!inet_ntop(af, addr, ref, sizeof(ref)) || strcmp(mine, ref) != 0 || n != strlen(ref)) abort();
    char ctext[IP_TEXT_SIZE];
    if (client_ip_text(&ss, ctext) != n || strcmp(ctext, mine) != 0) abort();
    uint8_t back[16];
    if (ip_text_parse(mine, back) != af || memcmp(back, addr, alen) != 0) abort();   /* (from the thread's client) */
    check_parse(mine);
    set_other_client();
    check_parse(mine);                                                                /* (cold) */

    /* the rest: a text of its own (the first line), then CIDR rules, one per line */
    const size_t off = 1 + alen;
    char buf[1024];
    size_t m = size - off < sizeof(buf) - 1 ? size - off : sizeof(buf) - 1;
    memcpy(buf, data + off, m);
    buf[m] = '\0';
    char *lines[17];
    int nl = 0;
    for (char *p = buf; p && nl < 17;) {
        lines[nl++] = p;
        char *e = strchr(p, '\n');
        if (e) {
            *e = '\0';
            p = e + 1;
        } else {
            p = NULL;
        }
    }
    check_parse(lines[0]);
    (void)client_ip_text(&ss, ctext);
    check_parse(lines[0]);                                                            /* (another text than the thread's client) */

    char **rules = lines + 1;
    const int nr = nl - 1;
    if (nr <= 0) return 0;
    acl_entry_t *parsed = acl_list_parse(rules, nr);
    if (!parsed) return 0;
    /* the client's text (and the first line as a text): from the thread's client, then cold; the list and each rule alone */
    for (int pass = 0; pass < 2; pass++) {
        const char *t = pass == 0 ? mine : lines[0];
        (void)client_ip_text(&ss, ctext);
        const bool hot = check_acl_bin(t, parsed, nr);
        bool hot_e[16];
        for (int i = 0; i < nr; i++) hot_e[i] = cidr_entry_match_str(&parsed[i].cidr, t);
        set_other_client();
        const bool cold = check_acl_bin(t, parsed, nr);
        if (hot != cold) abort();
        for (int i = 0; i < nr; i++)
            if (cidr_entry_match_str(&parsed[i].cidr, t) != hot_e[i]) abort();
    }
    free(parsed);
    return 0;
}
