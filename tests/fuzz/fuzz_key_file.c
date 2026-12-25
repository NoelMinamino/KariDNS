/*
 * fuzz_key_file.c - libFuzzer harness for what karidns-signzone reads DNSKEY records from (tools/admin/karidns_signzone.c, included, main renamed): a .key file (rr_read(),
 * key_file_read()) and the zone file of dsfromkey -f (load_dnskeys()).
 *
 * The first octet chooses the zone name (plain, capital letters, special characters), the rest is the text.  Properties, besides no crash, no hang and no out-of-bounds access:
 *   - the DNSKEY RR written from a .key file that key_file_read() accepts reads back as the same RDATA, owner and TTL, and as a zone file with that one record (when the owner is the
 *     zone and the zone parser takes such a key)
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
    static keyfile_t k, k2;
    if (key_file_read(text, len, &k) == NULL) {
        char zf[NAME_FILE_MAX], nt[ZD_NAME_TEXT_MAX];
        if (k.rl < 5 || k.rl > sizeof(k.rd) || k.rd[2] != 3 || !name_file_text(k.owner, zf, sizeof(zf))) abort();
        for (const char *p = zf; *p; p++)               /* a file name has no other characters than these */
            if (!isdigit((unsigned char)*p) && !islower((unsigned char)*p) && !strchr("-_.%", *p) && !(isxdigit((unsigned char)*p) && isupper((unsigned char)*p))) abort();
        static char line[2 * 4 * DNSSEC_DNSKEY_RDATA_MAX / 3 + ZD_NAME_TEXT_MAX + 64];
        int o = snprintf(line, sizeof(line), "%s %u IN DNSKEY %u 3 %u ", name_bind_text(k.owner, nt), k.ttl, (unsigned)(k.rd[0] << 8 | k.rd[1]), k.rd[3]);
        zd_b64_encode(k.rd + 4, k.rl - 4, line + o);
        strcat(line, "\n");
        if (key_file_read(line, strlen(line), &k2) != NULL || k.rl != k2.rl || memcmp(k.rd, k2.rd, k.rl) != 0 || k.ttl != k2.ttl || !name_is(k2.owner, k.owner)) abort();
        if (name_is(k.owner, zone)) check_zone_file(line, strlen(line), zone, k.rd, k.rl);
    }
    bool include = false;                              /* ($INCLUDE reads files: not here) */
    for (size_t i = 0; i + 8 <= len && !include; i++) include = strncasecmp(text + i, "$INCLUDE", 8) == 0;
    if (!include) check_zone_file(text, len, zone, NULL, 0);
    free(text);
    return 0;
}
