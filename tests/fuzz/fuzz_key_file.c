/*
 * fuzz_key_file.c - libFuzzer harness for what karidns-signzone reads DNSKEY records from (tools/admin/karidns_signzone.c, included, main renamed): a .key file (rr_read(),
 * key_file_read(), dnskey_from_text()) and the zone file of dsfromkey -f (load_dnskeys()).
 *
 * The first octet chooses the zone name (plain, capital letters, special characters), the rest is the text.  Properties, besides no crash, no hang and no out-of-bounds access:
 *   - a .key file that key_file_read() accepts gives the same RDATA to dnskey_from_text(), and the DNSKEY RR written from it reads back as the same RDATA, by both readers and as a
 *     zone file with that one record (when the zone parser takes such a key)
 *   - the DNSKEY records of a zone file are in canonical order, none twice (BIND's DNSKEY RRset)
 */
#define main karidns_signzone_main
#include "../../tools/admin/karidns_signzone.c"
#undef main

static const char *const k_zones[4] = { "example.com.", "EXAMPLE.com.", "x+y.example.", "a\\.b.example." };

static void check_zone_file(const char *text, size_t len, const char *zone, const uint8_t *want, size_t wl) {
    zone_canon_rr_t *v = NULL;
    size_t n = 0;
    char err[SZ_ERR];
    if (!load_dnskeys(text, len, zone, "fuzz", &v, &n, err, sizeof(err))) return;
    const uint8_t *prev = NULL;
    size_t pl = 0;
    for (size_t i = 0; i < n; i++) {
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(&v[i], &rl);
        if (rl < 4) abort();
        if (prev) {
            int c = memcmp(prev, rd, pl < rl ? pl : rl);
            if (c > 0 || (c == 0 && pl >= rl)) abort();
        }
        if (want && (rl != wl || memcmp(rd, want, wl) != 0)) abort();
        prev = rd;
        pl = rl;
    }
    if (want && n != 1) abort();
    zone_canon_free(v, n);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1 || size > 20000) return 0;
    const char *zone = k_zones[data[0] & 3];
    size_t len = size - 1;
    char *text = malloc(len + 1);                      /* (as read_fd_all() gives it: a NUL after the end; the exact size, so that a read past it is seen) */
    if (!text) return 0;
    memcpy(text, data + 1, len);
    text[len] = '\0';
    uint8_t rd[DNSSEC_DNSKEY_RDATA_MAX], rd2[DNSSEC_DNSKEY_RDATA_MAX];
    size_t rl = 0, rl2 = 0;
    char owner[512] = "";
    const char *why = key_file_read(text, len, zone, rd, sizeof(rd), &rl);
    bool found = dnskey_from_text(text, len, rd2, sizeof(rd2), &rl2, owner, sizeof(owner));
    if (found && (rl2 < 5 || rl2 > sizeof(rd2) || rd2[2] != 3)) abort();
    if (!why) {
        if (!found || rl != rl2 || memcmp(rd, rd2, rl) != 0) abort();
        static char line[2 * 4 * DNSSEC_DNSKEY_RDATA_MAX / 3 + 256];
        int o = snprintf(line, sizeof(line), "%s 300 IN DNSKEY %u 3 %u ", zone, (unsigned)(rd[0] << 8 | rd[1]), rd[3]);
        zd_b64_encode(rd + 4, rl - 4, line + o);
        strcat(line, "\n");
        if (key_file_read(line, strlen(line), zone, rd2, sizeof(rd2), &rl2) != NULL || rl != rl2 || memcmp(rd, rd2, rl) != 0 || g_dnskey_ttl > 0x7fffffffU) abort();
        check_zone_file(line, strlen(line), zone, rd, rl);
    }
    bool include = false;                              /* ($INCLUDE reads files: not here) */
    for (size_t i = 0; i + 8 <= len && !include; i++) include = strncasecmp(text + i, "$INCLUDE", 8) == 0;
    if (!include) check_zone_file(text, len, zone, NULL, 0);
    char zf[NAME_FILE_MAX];
    if (owner[0] && name_file_text(owner, zf, sizeof(zf)))              /* a file name has no other characters than these */
        for (const char *p = zf; *p; p++)
            if (!isdigit((unsigned char)*p) && !islower((unsigned char)*p) && !strchr("-_.%", *p) && !(isxdigit((unsigned char)*p) && isupper((unsigned char)*p))) abort();
    free(text);
    return 0;
}
