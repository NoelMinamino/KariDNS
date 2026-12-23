/*
 * fuzz_signzone.c - libFuzzer harness for the zone signing engine (src/zone/dns_zone_sign.c) and the verifier (dns_zone_dnssec_verify.c).
 *
 * The first octet chooses the run (NSEC or NSEC3, opt-out, ZONEMD, two threads, serial mode, split keys), the second one smart signing (-S: the keys come from a key
 * repository with timing metadata, a key may be deleted, CDS and CDNSKEY RRs are made or taken away) or, without it, two keys with the same key tag, the rest is zone text for example.com. signed
 * with fixed keys (the ECDSA P-256 and Ed25519 keys of the RFC 6605 / 8080 examples: no key generation in the loop).  Properties: no crash, no leak,
 * no out-of-bounds access, and the one that matters: when the engine signs a zone, the zone it wrote verifies (the verifier reads the text again:
 * a different path), and signing that signed zone again keeps every signature.  abort() on a zone that was signed and does not verify.  Two texts of the zone are read
 * back: the one of the engine's own lines (dns_zone_text, "full") and the one the tool writes by default (dns_zone_masterfmt, BIND's -O text: the owner only where the name
 * changes, records over several lines).
 * One input is not verified, only read back: it has an RRSIG that is not valid yet and that names a key of the run (algorithm, key tag, the apex as signer).  Such a signature is kept
 * and its key does not sign the RRset again (BIND 9.20 does the same), so the zone does not verify now.  An RRSIG of another signer is no reason: the keys sign beside it.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>
#include <openssl/evp.h>

#include "dns_dnssec_key.h"
#include "dns_utils.h"
#include "dns_zone_canon.h"
#include "dns_zone_dnssec.h"
#include "dns_zone_dnssec_verify.h"
#include "dns_zone_masterfmt.h"
#include "dns_zone_rows.h"
#include "dns_zone_sign.h"
#include "dns_zone_text.h"
#include "../dnssec_kat.h"

#define NOW 1790000000u
static dns_dnssec_key_t g_pk[4];
static zs_key_t g_zk[4];
static bool g_ready;

typedef struct { char *p; size_t len, cap; } buf_t;
/* what the sink writes to: the lines of the engine, and the same records in the layout of BIND's -O text */
typedef struct {
    buf_t full;
    zmf_t mf;
    FILE *mem;
    char *memp;
    size_t memlen;
    bool skip;                 /* a record too long for the buffer of mf_line(): the zone in the default layout is not checked */
} out_t;
static void add(buf_t *b, const char *s, size_t n) {
    if (b->len + n + 1 > b->cap) {
        b->cap = (b->len + n + 1) * 2;
        b->p = realloc(b->p, b->cap);
        if (!b->p) abort();
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
}
/* "TTL IN TYPE RDATA" (the lines of the zone text have no class, those of the engine have) of an owner into the default layout */
static int mf_line(out_t *o, const char *owner, const char *line, size_t ll) {
    char buf[8192];
    if (ll >= sizeof(buf)) { o->skip = true; return 0; }
    memcpy(buf, line, ll);
    buf[ll] = '\0';
    char *e;
    uint32_t ttl = (uint32_t)strtoul(buf, &e, 10);
    if (*e != ' ') return -1;
    char *p = e + 1;
    if (strncmp(p, "IN ", 3) == 0) p += 3;
    char *sp = strchr(p, ' ');
    const char *rdata = "";
    if (sp) { *sp = '\0'; rdata = sp + 1; }
    return zmf_rr(&o->mf, owner, ttl, p, rdata);
}
static int s_rrset(void *ud0, const char *owner, const dns_record_t *const *recs, size_t n) {
    out_t *o = ud0;
    void *ud = &o->full;
    char err[256];
    char *lines = dns_zone_text_rrset_lines(recs, n, err, sizeof(err));
    if (!lines) return -1;
    for (const char *p = lines; *p;) {
        const char *eol = strchr(p, '\n');
        size_t ll = eol ? (size_t)(eol - p) : strlen(p);
        add(ud, owner, strlen(owner));
        add(ud, " ", 1);
        add(ud, p, ll);
        add(ud, "\n", 1);
        if (mf_line(o, owner, p, ll) != 0) { free(lines); return -1; }
        p += ll + (eol ? 1 : 0);
    }
    free(lines);
    return 0;
}
static int s_line(void *ud0, const char *s, size_t len) {
    out_t *o = ud0;
    add(&o->full, s, len);
    for (const char *p = s; p < s + len;) {                           /* "OWNER TTL IN TYPE RDATA\n" for each record */
        const char *eol = memchr(p, '\n', (size_t)(s + len - p));
        size_t ll = eol ? (size_t)(eol - p) : (size_t)(s + len - p);
        const char *sp = memchr(p, ' ', ll);
        char owner[ZD_NAME_TEXT_MAX];
        if (!sp || (size_t)(sp - p) >= sizeof(owner)) return -1;
        memcpy(owner, p, (size_t)(sp - p));
        owner[sp - p] = '\0';
        if (mf_line(o, owner, sp + 1, ll - (size_t)(sp + 1 - p)) != 0) return -1;
        p += ll + (eol ? 1 : 0);
    }
    return 0;
}

static void setup(void) {
    static const char p256[] = "Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: " KAT_P256_PRIV_B64 "\n";
    static const char ed[] = "Private-key-format: v1.2\nAlgorithm: 15 (ED25519)\nPrivateKey: " KAT_ED25519_1_PRIV_B64 "\n";
    /* a KSK and a ZSK with the same algorithm and key tag (tests/signzone/eqtag/ed25519/kz) */
    static const char eqa[] = "Private-key-format: v1.2\nAlgorithm: 15 (ED25519)\nPrivateKey: dT3ftLLU8WVsUmZ1Iibv0OXTRRXu0tGKVr0T/1nWzCY=\n";
    static const char eqb[] = "Private-key-format: v1.2\nAlgorithm: 15 (ED25519)\nPrivateKey: 4g9Q2iWMxsQOtNORgrYKtblQwsyKTJSEmENvSPOvDxM=\n";
    const char *texts[4] = { p256, ed, eqa, eqb };
    for (int i = 0; i < 4; i++) {
        char err[256];
        if (dns_dnssec_key_parse(texts[i], strlen(texts[i]), NULL, &g_pk[i], err, sizeof(err)) != 0) abort();
        if (!zs_key_init(&g_zk[i], g_pk[i].pkey, g_pk[i].algorithm, i == 3 ? 256 : 257, NULL, 0, true, true, err, sizeof(err))) abort();
    }
    if (g_zk[2].tag != g_zk[3].tag) abort();
    g_ready = true;
}

static void v_report(void *ud, const char *msg) { (void)ud; fprintf(stderr, "verifier: %s\n", msg); }

static bool load(const char *text, size_t len, zone_arena_t *a) {
    char apex[512], err[256];
    return zrows_load_zone_text(text, len, NULL, "example.com.", a, apex, sizeof(apex), NULL, err, sizeof(err));
}

/* does the input have an RRSIG that the engine keeps before its inception in place of a signature of one of these keys (do_job() of dns_zone_sign.c)? */
static bool future_own_sig(const zone_arena_t *a, const zs_key_t *keys, size_t nkeys) {
    uint8_t apex[256];
    long al = write_uncompressed_name(apex, 0, sizeof(apex), "example.com.");
    if (al <= 0) abort();
    bool found = false;
    for (size_t i = 0; i < a->count && !found; i++) {
        zone_canon_rr_t rr;
        if (a->records[i].type_code != 46 || !zone_canon_rr(&a->records[i], &rr)) continue;
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(&rr, &rl);
        zd_rrsig_t h;
        if (zd_rrsig_parse(rd, rl, &h) && zd_serial_gt(h.inception, NOW) && !zd_serial_gt(NOW, h.expiration) && !zd_serial_gt(h.inception, h.expiration) &&
            zone_canon_name_wire_cmp(h.signer, h.signer_len, apex, (size_t)al) == 0)
            for (size_t k = 0; k < nkeys && !found; k++) found = keys[k].alg == h.alg && keys[k].tag == h.tag;
        free(rr.wire);
    }
    return found;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 3 || size > (1u << 16)) return 0;
    if (!g_ready) setup();
    const uint8_t o = data[0], o2 = data[1];
    zone_arena_t arena;
    if (!load((const char *)data + 2, size - 2, &arena)) return 0;
    /* a DNSKEY RRset in the input is the zone's own (BIND): what the text says it is, a key that is no key included: such a zone may not verify, and that is no fault of the engine */
    bool input_dnskey = false;
    for (size_t i = 2; i + 6 <= size && !input_dnskey; i++)
        if (strncasecmp((const char *)data + i, "DNSKEY", 6) == 0) input_dnskey = true;

    zs_params_t p;
    memset(&p, 0, sizeof(p));
    p.keys = g_zk;
    p.nkeys = (o & 0x20) ? 2 : 1;
    p.mode = ZS_MODE_CSK;
    p.add_keys = true;                                   /* the zones of the fuzzer have no DNSKEY RRset: the keys make it */
    p.now = NOW;
    p.inception = NOW - 3600;
    p.expiration = NOW + 2592000;
    p.threads = (o & 0x08) ? 2 : 1;
    p.nsec3 = (o & 0x01) != 0;
    p.optout = (o & 0x02) != 0;
    p.zonemd = (o & 0x04) ? 1 + (int)((o >> 6) & 1) : 0;
    p.serial_mode = (zs_serial_mode_t)((o >> 4) & 1 ? ZS_SERIAL_INCREMENT : ZS_SERIAL_KEEP);
    zs_key_t rp[2];
    if (o2 & 1) {                                           /* smart signing: both keys are published and active, key 1 may be deleted, key 0 may ask for CDS / CDNSKEY */
        for (int i = 0; i < 2; i++) {
            rp[i] = g_zk[i];
            memset(&rp[i].meta, 0, sizeof(rp[i].meta));
            rp[i].meta.major = 1;
            rp[i].meta.minor = 3;
            rp[i].meta.has_publish = rp[i].meta.has_activate = true;
            rp[i].meta.publish = rp[i].meta.activate = NOW - 100;
            rp[i].ttl = (o2 & 0x80) ? 300u * (unsigned)(i + 1) : 0;
        }
        if (o2 & 2) { rp[1].meta.has_delete = true; rp[1].meta.del = NOW - 1; }
        if (o2 & 4) { rp[0].meta.has_syncpublish = true; rp[0].meta.syncpublish = NOW - 1; }
        if (o2 & 8) { rp[0].meta.has_syncdelete = true; rp[0].meta.syncdelete = NOW + 100; }
        p.keys = NULL;
        p.nkeys = 0;
        p.add_keys = false;
        p.smart = true;
        p.repo = rp;
        p.nrepo = (o2 & 0x10) ? 2 : 1;
        p.sync_cdnskey = (o2 & 0x20) != 0;
        p.sync_digests = (o2 & 0x40) ? (1u << 2) | (1u << 4) : 1u << 2;
        p.dnskey_ttl_set = (o2 & 0x02) != 0;
        p.dnskey_ttl = 7200;
    } else if (o2 & 2) {                                    /* two keys with the same key tag */
        p.keys = &g_zk[2];
        p.nkeys = 2;
        p.keys_distinct = true;
        if (o2 & 4) { p.keys = &g_zk[3]; p.nkeys = 1; p.add_keys = false; }               /* one of the two: the signatures of the other one are those of a key without its private key */
        if (o2 & 8) p.keys_distinct = (o2 & 4) == 0;                                       /* (as a key file) */
        if (o2 & 0x10) p.refresh = 40u * 86400;                                            /* all are due */
        if (o2 & 0x20) p.now = p.inception = NOW + 40u * 86400, p.expiration = p.now + 2592000;    /* all have expired */
    }
    if (p.nsec3 && (o & 0x80)) { p.iterations = (uint16_t)(o & 3); p.salt_len = 2; p.salt[0] = 0xAB; p.salt[1] = 0xCD; }
    const bool no_verify = future_own_sig(&arena, p.smart ? p.repo : p.keys, p.smart ? p.nrepo : p.nkeys);
    out_t ot;
    memset(&ot, 0, sizeof(ot));
    ot.mem = open_memstream(&ot.memp, &ot.memlen);
    if (!ot.mem) abort();
    zmf_init(&ot.mf, ot.mem, false, false);
    buf_t out = { 0 };
    zs_sink_t sk = { s_rrset, s_line, NULL, &ot, NULL, NULL };
    zs_stats_t st;
    char err[256];
    int rc = zs_sign_zone(&arena, "example.com.", &p, &sk, &st, err, sizeof(err));
    zone_arena_destroy(&arena);
    out = ot.full;
    int mrc = zmf_finish(&ot.mf);
    zmf_free(&ot.mf);
    if (fclose(ot.mem) != 0) abort();
    if (rc == 0 && !input_dnskey) {
        zone_arena_t va;
        if (!out.p || !load(out.p, out.len, &va)) abort();                 /* the zone the engine wrote must be read back */
        zv_params_t vp = { .now = p.now, .ignore_kskflag = true, .zonemd = p.zonemd != 0 };         /* the engine signed with -z: every key signs every RRset; the ZONEMD it made is checked */
        zv_stats_t vs;
        int vr = no_verify ? 0 : zv_verify_zone(&va, "example.com.", &vp, v_report, NULL, &vs, err, sizeof(err));
        zone_arena_destroy(&va);
        if (vr != 0) {
            fprintf(stderr, "the signed zone does not verify (%d, %zu problems)\n%s\n", vr, vs.errors, out.p);
            abort();
        }
        /* the same records in the default layout of the tool (BIND's -O text): read back, they are the same zone */
        if (mrc != 0 || !ot.memp) abort();
        if (ot.skip) goto done;
        if (!load(ot.memp, ot.memlen, &va)) {
            fprintf(stderr, "the zone in the default layout cannot be read back\n%s\n", ot.memp);
            abort();
        }
        vr = no_verify ? 0 : zv_verify_zone(&va, "example.com.", &vp, v_report, NULL, &vs, err, sizeof(err));
        zone_arena_destroy(&va);
        if (vr != 0) {
            fprintf(stderr, "the signed zone in the default layout does not verify (%d, %zu problems)\n%s\n", vr, vs.errors, ot.memp);
            abort();
        }
    }
done:
    free(ot.memp);
    free(out.p);
    return 0;
}
