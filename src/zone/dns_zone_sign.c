/*
 * dns_zone_sign.c - the zone signing engine.  See dns_zone_sign.h; the rules it follows are in dns_zone_dnssec.h and docs/karidns-signzone.md.
 *
 * Flow: collect the RRs of the arena in canonical wire form (the input's DNSKEY / RRSIG / NSEC / NSEC3 / NSEC3PARAM are set aside), give each
 * RRset one TTL, classify the names, make the generated RRsets (DNSKEY, NSEC or NSEC3 chain, NSEC3PARAM), list every RRset of the output in
 * canonical order as a job, sign the jobs in chunks (threads share nothing but the read-only keys and the read-only input), and write each
 * chunk in order.  A ZONEMD, when asked for, is made last, over the wire form of everything that was written.
 */
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include "dns_zone_sign.h"
#include "dns_zone_dnssec.h"
#include "dns_utils.h"
#include "dns_wire.h"

#define ZS_CHUNK 2048
#define JF_SIGN 0x1
#define JF_DNSKEY 0x2          /* signed by the DNSKEY signers (the key-signing keys in split mode): the apex DNSKEY, CDS and CDNSKEY RRsets */
#define JF_GEN 0x4             /* made by the engine: no input records */

static inline uint32_t rd32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static inline void wr16(uint8_t *p, unsigned v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void wr32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }

static void emsg(char *err, size_t errlen, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void emsg(char *err, size_t errlen, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* keys                                                                                                            */
/* ------------------------------------------------------------------------------------------------------------- */

bool zs_key_init(zs_key_t *k, EVP_PKEY *priv, uint8_t alg, uint16_t flags, const uint8_t *dnskey, size_t dnskey_len, bool active, bool published,
                 char *err, size_t errlen) {
    memset(k, 0, sizeof(*k));
    if (active && !priv) {
        emsg(err, errlen, "an active key needs its private key");
        return false;
    }
    if (priv) {
        k->dnskey_len = dns_dnssec_dnskey_rdata(priv, alg, flags, k->dnskey, sizeof(k->dnskey));
        if (k->dnskey_len == 0) {
            emsg(err, errlen, "the public key of the algorithm %u key cannot be made", alg);
            return false;
        }
    } else {
        if (!dnskey || dnskey_len < 5 || dnskey_len > sizeof(k->dnskey)) {
            emsg(err, errlen, "a published key without a private key needs its DNSKEY RDATA");
            return false;
        }
        memcpy(k->dnskey, dnskey, dnskey_len);
        k->dnskey_len = dnskey_len;
        alg = dnskey[3];
        flags = (uint16_t)(((unsigned)dnskey[0] << 8) | dnskey[1]);
    }
    /* RFC 4034 section 2.1.1: a key with the Zone Key bit (bit 7) clear MUST NOT verify an RRSIG over an RRset, so it must not be published as a zone key;
     * RFC 5011 section 2.1: the REVOKE bit (bit 8) marks a key that is on its way out; BIND lets an active revoked key sign the DNSKEY RRset (and nothing else), so it is no error here.  Only the SEP bit (bit 15) is free. */
    if (!(flags & ZD_KEYFLAG_ZONE) || (flags & ~(unsigned)(ZD_KEYFLAG_ZONE | ZD_KEYFLAG_REVOKE | ZD_KEYFLAG_SEP))) {
        emsg(err, errlen, "DNSKEY flags %u: %s", (unsigned)flags,
             !(flags & ZD_KEYFLAG_ZONE) ? "the Zone Key bit (bit 7) is 0: RFC 4034 section 2.1.1 says such a key MUST NOT verify an RRSIG" :
                                                   "bits other than Zone Key, REVOKE and SEP are reserved (RFC 4034 section 2.1.1)");
        return false;
    }
    k->pub = dns_dnssec_pubkey_from_dnskey(k->dnskey, k->dnskey_len, err, errlen);
    if (!k->pub) return false;
    k->pkey = priv;
    k->alg = alg;
    k->flags = flags;
    k->tag = dns_dnssec_key_tag(k->dnskey, k->dnskey_len);
    k->active = active;
    k->published = published || active;
    return true;
}

void zs_key_clear(zs_key_t *k) {
    EVP_PKEY_free(k->pub);
    memset(k, 0, sizeof(*k));
}

/* ------------------------------------------------------------------------------------------------------------- */
/* serial                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------- */

uint32_t zs_next_serial(zs_serial_mode_t mode, uint32_t old, uint32_t now, uint32_t date_base) {
    uint32_t n;
    switch (mode) {
    case ZS_SERIAL_UNIXTIME: n = zd_serial_gt(now, old) ? now : old + 1; break;
    case ZS_SERIAL_DATE: n = zd_serial_gt(date_base, old) ? date_base : old + 1; break;
    case ZS_SERIAL_INCREMENT: n = old + 1; break;
    default: return old;
    }
    return n == 0 ? 1 : n;                  /* BIND 9.20: the serial never becomes 0 */
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the context                                                                                                     */
/* ------------------------------------------------------------------------------------------------------------- */

typedef struct {
    zd_rrsig_t h;
    uint8_t *sig;
    bool own;
    int8_t vstate;             /* -a: 1 the new signature verified, -1 it did not, 0 not asked */
} zs_res_t;

typedef struct {
    const zone_canon_rr_t *set;
    uint32_t n;
    uint32_t ttl;
    uint32_t name;             /* index of the name for the owner text, UINT32_MAX when owner_text is set */
    uint16_t type;
    uint8_t labels;
    uint8_t flags;
    char *owner_text;          /* owned: a generated owner (NSEC3) */
    uint32_t next_name;        /* NSEC: the index of the next name (its text is made when the NSEC is written) */
    zs_res_t *res;
    uint16_t nres;
    const char *fail;
} zs_job_t;

/* a key as the retention of the signatures of the input knows it (BIND's key list: the keys named, the keys of the DNSKEY RRset, the key files that signatures name) */
typedef struct {
    uint8_t alg;
    uint16_t tag, flags;
    EVP_PKEY *pub;             /* not owned */
    bool signing;              /* issigningkey(): signs (a key with its private key that was named or found for the zone) */
    bool published;            /* ispublishedkey() */
    bool pubonly;              /* no private key: an "offline" key, its signatures are kept whatever they are */
    bool zone_key;             /* iszonekey(): the Zone Key bit */
    bool active_now;           /* dns_dnssec_keyactive() */
    size_t key_idx;            /* a signing key: its index in keys */
} zs_kn_t;

typedef struct zs_ctx {
    const zs_params_t *p;
    const zone_arena_t *arena;
    const char *domain;
    uint8_t apex[256];
    size_t apex_len;
    char signer_text[ZD_NAME_TEXT_MAX];
    char domain_abs[ZD_NAME_TEXT_MAX];
    char otext[ZD_NAME_TEXT_MAX], ntext[ZD_NAME_TEXT_MAX];      /* the owner text and the next-name text of the RRset being written */

    zone_canon_rr_t *rrs;      /* the data RRs, sorted */
    size_t nrr;
    zone_canon_rr_t *cand_rr;  /* the RRSIGs of the input */
    size_t ncand_rr;
    zd_sigent_t *cand;           /* sorted by owner and covered type */
    size_t ncand;
    dns_record_t *patched;     /* records with the TTL of their RRset */
    size_t npatched;
    dns_record_t soa_copy;
    char *soa_rd[MAX_RDATA];
    char soa_serial_text[16];
    uint32_t soa_ttl, soa_minimum, nsec_ttl, dnskey_ttl;
    bool dnskey_ttl_set;       /* the input has a DNSKEY RRset with a TTL (an explicit 0 is a TTL: RFC 2181 section 8) */
    zs_params_t pc;            /* the parameters with the chain as it is resolved (resolve_chain()) */
    size_t in_nsec;            /* NSEC RRs of the input */
    bool in_n3p;               /* the apex has an NSEC3PARAM that BIND uses (SHA-1, flags 0): its parameters */
    uint8_t in_n3p_salt[255];
    uint8_t in_n3p_salt_len;
    uint16_t in_n3p_iter;
    size_t in_n3p_any;         /* NSEC3PARAM RRs at the apex */
    bool in_n3_flags_known;    /* an NSEC3 RR of the chain was found: its flags */
    uint8_t in_n3_flags;
    dns_record_t *ds_recs;     /* the DS records -g put in */
    zone_canon_rr_t *dk_in;    /* the DNSKEY RRs of the input apex (canonical wire form; the RRset is kept, BIND) */
    size_t n_dk_in;
    zs_key_t own[ZS_MAX_KEYS]; /* the keys that keyload found for the DNSKEYs of the zone */
    size_t nown;
    const zs_key_t *keys;      /* the keys that sign: p->keys, or own */
    size_t nkeys;
    bool ksk_of_alg[256];      /* a key-signing key (SEP flag, or -k) that is not revoked exists for the algorithm: among the keys, the DNSKEY RRset */
    zs_kn_t *kn;               /* the keys that signatures of the input may name */
    size_t nkn;
    EVP_PKEY **kn_pub;         /* the public keys made for kn (owned) */
    size_t nkn_pub;

    zd_zone_t z;
    zone_canon_rr_t *gen;      /* generated RRs (NSEC3PARAM, DNSKEY, NSEC / NSEC3, ZONEMD) */
    size_t ngen, gen_cap;
    zs_job_t *jobs;
    size_t njobs, jcap;
    const dns_record_t **recs_tmp;

    size_t sign_norm[ZS_MAX_KEYS], n_norm;     /* the keys that sign the RRsets that are neither of the next two */
    size_t sign_dk[ZS_MAX_KEYS], n_dk;         /* the apex DNSKEY RRset */
    size_t sign_cds[ZS_MAX_KEYS], n_cds;       /* the apex CDS and CDNSKEY RRsets: the DNSKEY keys that are not revoked */

    zone_canon_wire_t *zm;     /* the wire form of the output, for a ZONEMD */
    size_t nzm, zm_cap;
    zone_canon_rr_t *zm_own;   /* RRSIG RRs made for it */
    size_t nzm_own, zm_own_cap;

    const zs_sink_t *sink;
    zs_stats_t *st;
    char *err;
    size_t errlen;
    uint32_t exp_base_diff;
} zs_ctx_t;

static void warnf(zs_ctx_t *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void warnf(zs_ctx_t *c, const char *fmt, ...) {
    if (!c->sink->warn) return;
    char buf[300];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    c->sink->warn(c->sink->ud, buf);
}

static bool gen_add(zs_ctx_t *c, const uint8_t *owner, size_t olen, uint16_t type, uint32_t ttl, const uint8_t *rd, size_t rdlen, zone_canon_rr_t **out) {
    if (c->ngen == c->gen_cap) {
        size_t nc = c->gen_cap ? c->gen_cap * 2 : 64;
        zone_canon_rr_t *ng = realloc(c->gen, nc * sizeof(*ng));
        if (!ng) return false;
        c->gen = ng;
        c->gen_cap = nc;
    }
    if (!zd_make_rr(&c->gen[c->ngen], owner, olen, type, ttl, rd, rdlen)) return false;
    if (out) *out = &c->gen[c->ngen];
    c->ngen++;
    return true;
}

static zs_job_t *job_add(zs_ctx_t *c) {
    if (c->njobs == c->jcap) {
        size_t nc = c->jcap ? c->jcap * 2 : 1024;
        zs_job_t *nj = realloc(c->jobs, nc * sizeof(*nj));
        if (!nj) return NULL;
        c->jobs = nj;
        c->jcap = nc;
    }
    zs_job_t *j = &c->jobs[c->njobs++];
    memset(j, 0, sizeof(*j));
    j->name = UINT32_MAX;
    return j;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the candidates (RRSIGs of the input)                                                                            */
/* ------------------------------------------------------------------------------------------------------------- */

/* ------------------------------------------------------------------------------------------------------------- */
/* signing a job                                                                                                   */
/* ------------------------------------------------------------------------------------------------------------- */

typedef struct {
    zs_ctx_t *c;
    uint8_t *buf;
    size_t bufcap;
    uint8_t sig[DNSSEC_SIG_MAX];
} zs_worker_t;

static bool rnd_below(uint32_t n, uint32_t *out) {
    if (n <= 1) { *out = 0; return true; }
    uint32_t lim = UINT32_MAX - (UINT32_MAX % n), r;
    do {
        if (RAND_bytes((unsigned char *)&r, sizeof(r)) != 1) return false;
    } while (r >= lim);
    *out = r % n;
    return true;
}

static zs_res_t *res_add(zs_job_t *j, size_t cap_hint, size_t *cap) {
    (void)cap_hint;
    if (j->nres == *cap) {
        size_t nc = *cap ? *cap * 2 : 4;
        zs_res_t *nr = realloc(j->res, nc * sizeof(*nr));
        if (!nr) return NULL;
        j->res = nr;
        *cap = nc;
    }
    return &j->res[j->nres++];
}

/* The key an RRSIG of the input names (BIND keythatsigned(): the keys that are named or in the zone, else a key file of the key directory) */
static const zs_kn_t *kn_find(const zs_ctx_t *c, uint8_t alg, uint16_t tag) {
    for (size_t i = 0; i < c->nkn; i++)
        if (c->kn[i].alg == alg && c->kn[i].tag == tag) return &c->kn[i];
    return NULL;
}

/* does the RRSIG verify over this RRset as it is now (BIND setverifies()): signer, covered type, labels, Original TTL, the signature */
static bool sig_verifies(zs_worker_t *w, const zs_job_t *j, const zs_kn_t *kn, const zd_rrsig_t *h) {
    const zs_ctx_t *c = w->c;
    if (h->covered != j->type || h->labels != j->labels || !kn->pub) return false;
    if (h->signer_len != c->apex_len || zone_canon_name_wire_cmp(h->signer, h->signer_len, c->apex, c->apex_len) != 0) return false;
    size_t need = zd_signed_data_size(j->set, j->n, h->signer_len);
    if (need > w->bufcap) {
        uint8_t *nb = realloc(w->buf, need);
        if (!nb) return false;
        w->buf = nb;
        w->bufcap = need;
    }
    size_t dl = zd_signed_data(w->buf, h, j->set, j->n);
    return dns_dnssec_verify(kn->pub, kn->alg, w->buf, dl, h->sig, h->sig_len) == 1;
}

/* a new signature of the RRset by the key (BIND signwithkey()): the validity, the jitter; false with j->fail set */
static bool sign_new(zs_worker_t *w, zs_job_t *j, const zs_key_t *k, size_t *rcap) {
    zs_ctx_t *c = w->c;
    zd_rrsig_t nh = { .covered = j->type, .alg = k->alg, .labels = j->labels, .orig_ttl = j->ttl, .inception = c->p->inception, .tag = k->tag,
                      .signer = c->apex, .signer_len = c->apex_len };
    uint32_t jit = 0;
    if (!rnd_below(c->p->jitter, &jit)) { j->fail = "no random number"; return false; }
    nh.expiration = (j->type == 48 && c->p->dnskey_expiration ? c->p->dnskey_expiration : c->p->expiration) - jit;       /* -X: only the DNSKEY RRset */
    size_t need = zd_signed_data_size(j->set, j->n, c->apex_len);
    if (need > w->bufcap) {
        uint8_t *nb = realloc(w->buf, need);
        if (!nb) { j->fail = "out of memory"; return false; }
        w->buf = nb;
        w->bufcap = need;
    }
    size_t dl = zd_signed_data(w->buf, &nh, j->set, j->n);
    size_t sl = 0;
    if (dns_dnssec_sign(k->pkey, k->alg, c->p->sign_flags, w->buf, dl, w->sig, sizeof(w->sig), &sl) != 0) { j->fail = "signing failed"; return false; }
    uint8_t *sg = malloc(sl ? sl : 1);
    zs_res_t *r = sg ? res_add(j, 0, rcap) : NULL;
    if (!r) { free(sg); j->fail = "out of memory"; return false; }
    memcpy(sg, w->sig, sl);
    r->h = nh;
    r->h.sig = sg;
    r->h.sig_len = sl;
    r->sig = sg;
    r->own = true;
    r->vstate = 0;
    if (c->p->verify_new) {
        r->vstate = dns_dnssec_verify(k->pub, k->alg, w->buf, dl, sg, sl) == 1 ? 1 : -1;
    }
    return true;
}

/* BIND 9.20 dnssec-signzone signset(): each RRSIG of the input is kept or dropped by the key that made it (a key of the signing set: kept while it is good and not due, made again
 * otherwise; a key of the zone that does not sign: kept while it is good and not due, without a private key (offline) kept whatever it is; a key that is not known: kept while it is
 * not expired unless -R), then every signing key whose role covers the RRset and that has no signature left signs it. */
static void do_job(zs_worker_t *w, zs_job_t *j) {
    zs_ctx_t *c = w->c;
    if (!(j->flags & JF_SIGN)) return;
    bool dkset = (j->flags & JF_DNSKEY) != 0;
    const size_t *kl = !dkset ? c->sign_norm : j->type == 48 ? c->sign_dk : c->sign_cds;
    size_t nk = !dkset ? c->n_norm : j->type == 48 ? c->n_dk : c->n_cds;
    const uint8_t *owner = j->set[0].wire;
    size_t olen = zd_rr_owner_len(&j->set[0]);
    size_t lo, hi;
    zd_sig_range(c->cand, c->ncand, owner, olen, j->type, &lo, &hi);
    size_t rcap = 0;
    const uint32_t now = c->p->now;
    bool *signed_by = calloc(c->nkn ? c->nkn : 1, sizeof(*signed_by));
    if (!signed_by) { j->fail = "out of memory"; return; }
    for (size_t ci = lo; ci < hi && !j->fail; ci++) {
        zd_sigent_t *cd = &c->cand[ci];
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(cd->rr, &rl);
        zd_rrsig_t h;
        if (!zd_rrsig_parse(rd, rl, &h)) continue;
        bool future = zd_serial_gt(h.inception, now);
        bool apex_signer = h.signer_len == c->apex_len && zone_canon_name_wire_cmp(h.signer, h.signer_len, c->apex, c->apex_len) == 0;
        const zs_kn_t *kn = apex_signer ? kn_find(c, h.alg, h.tag) : NULL;
        bool expired = zd_serial_gt(now, h.expiration);
        bool refresh = zd_serial_gt(now + c->p->refresh, h.expiration);
        bool keep = false, resign = false;
        if (c->p->no_reuse) {
            /* everything is signed again (karidns extension): nothing is kept */
        } else if (zd_serial_gt(h.inception, h.expiration)) {
            /* dropped and not replaced: the validity period is invalid */
        } else if (!kn && !future) {
            /* dropped and not replaced: the private key of the signature is not to be found (BIND expecttofindkey()) */
        } else if (!kn || future) {
            keep = !expired && !c->p->remove_orphans;
        } else if (!kn->active_now && c->p->remove_inactive) {
            keep = false;
        } else if (kn->signing) {
            if (!refresh && h.orig_ttl == j->ttl && sig_verifies(w, j, kn, &h)) keep = true;
            else if (kn->pubonly) keep = true;
            else resign = true;
        } else if (!kn->published && c->p->remove_orphans) {
            keep = false;
        } else if (kn->zone_key) {
            if (!refresh && h.orig_ttl == j->ttl && sig_verifies(w, j, kn, &h)) keep = true;
            else if (kn->pubonly) keep = true;
        } else if (!refresh) {
            keep = true;
        }
        if (keep) {
            zs_res_t *r = res_add(j, 0, &rcap);
            if (!r) { j->fail = "out of memory"; break; }
            r->h = h;
            r->sig = (uint8_t *)h.sig;
            r->own = false;
            r->vstate = 0;
            cd->used = 1;
            if (kn) signed_by[kn - c->kn] = true;
        } else if (resign) {
            const zs_key_t *k = &c->keys[kn->key_idx];
            if (!sign_new(w, j, k, &rcap)) break;
            signed_by[kn - c->kn] = true;
        }
    }
    for (size_t ki = 0; ki < nk && !j->fail; ki++) {
        const zs_key_t *k = &c->keys[kl[ki]];
        const zs_kn_t *kn = kn_find(c, k->alg, k->tag);
        if (kn && signed_by[kn - c->kn]) continue;
        sign_new(w, j, k, &rcap);
    }
    free(signed_by);
}

typedef struct {
    zs_worker_t w;
    size_t a, b, t, T;
    pthread_t th;
} zs_thread_t;

static void *thread_main(void *arg) {
    zs_thread_t *t = arg;
    for (size_t i = t->a + t->t; i < t->b; i += t->T) do_job(&t->w, &t->w.c->jobs[i]);
    return NULL;
}

static bool run_chunk(zs_ctx_t *c, zs_worker_t *main_w, size_t a, size_t b) {
    size_t T = c->p->threads > 1 ? c->p->threads : 1;
    if (T > b - a) T = b - a;
    if (T <= 1) {
        for (size_t i = a; i < b; i++) do_job(main_w, &c->jobs[i]);
        return true;
    }
    zs_thread_t *ts = calloc(T, sizeof(*ts));
    if (!ts) return false;
    size_t started = 0;
    for (size_t t = 1; t < T; t++) {
        ts[t].w.c = c;
        ts[t].a = a;
        ts[t].b = b;
        ts[t].t = t;
        ts[t].T = T;
        if (pthread_create(&ts[t].th, NULL, thread_main, &ts[t]) != 0) break;
        started++;
    }
    for (size_t i = a; i < b; i++)                                   /* the main thread takes its share, and the share of a thread that did not start */
        if ((i - a) % T == 0 || (i - a) % T > started) do_job(main_w, &c->jobs[i]);
    for (size_t t = 1; t <= started; t++) {
        pthread_join(ts[t].th, NULL);
        free(ts[t].w.buf);
    }
    free(ts);
    return true;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* emitting                                                                                                        */
/* ------------------------------------------------------------------------------------------------------------- */

static bool zm_push(zs_ctx_t *c, const uint8_t *wire, size_t len) {
    if (c->nzm == c->zm_cap) {
        size_t nc = c->zm_cap ? c->zm_cap * 2 : 1024;
        zone_canon_wire_t *nz = realloc(c->zm, nc * sizeof(*nz));
        if (!nz) return false;
        c->zm = nz;
        c->zm_cap = nc;
    }
    c->zm[c->nzm].wire = wire;
    c->zm[c->nzm].len = len;
    c->nzm++;
    return true;
}

/* the presentation text of the name of a record of the input, from its wire form (the text in the record is the lexer's input, not always its output) */
static bool name_text_of(zs_ctx_t *c, size_t name_idx, char *out) {
    const dns_record_t *r = c->rrs[c->z.names[name_idx].first].rec;
    uint8_t w[256];
    long wl = write_uncompressed_name_ext(w, 0, sizeof(w), r->name, false);
    return wl > 0 && zd_name_text(w, (size_t)wl, out, ZD_NAME_TEXT_MAX) > 0;
}

static const char *job_owner_text(zs_ctx_t *c, const zs_job_t *j) {
    if (j->owner_text) return j->owner_text;
    if (!name_text_of(c, j->name, c->otext)) return "?";
    return c->otext;
}

static bool emit_job(zs_ctx_t *c, zs_job_t *j, zd_str_t *s) {
    const char *owner = job_owner_text(c, j);
    if (j->fail) {
        emsg(c->err, c->errlen, "%s (%s %s)", j->fail, owner, dns_type_to_string(j->type));
        return false;
    }
    if (!(j->flags & JF_GEN)) {
        size_t m = 0;
        for (uint32_t i = 0; i < j->n; i++) {
            if (i > 0) {
                zone_canon_wire_t a = { j->set[i - 1].wire, j->set[i - 1].len }, b = { j->set[i].wire, j->set[i].len };
                if (zone_canon_wire_cmp(&a, &b) == 0) continue;             /* a duplicate RR is written once */
            }
            c->recs_tmp[m++] = j->set[i].rec;
        }
        if (c->sink->rrset(c->sink->ud, owner, c->recs_tmp, m) != 0) {
            emsg(c->err, c->errlen, "the output cannot be written");
            return false;
        }
    } else {
        zd_str_reset(s);
        for (uint32_t i = 0; i < j->n; i++) {
            if (i > 0) {
                zone_canon_wire_t a = { j->set[i - 1].wire, j->set[i - 1].len }, b = { j->set[i].wire, j->set[i].len };
                if (zone_canon_wire_cmp(&a, &b) == 0) continue;
            }
            size_t rl;
            const uint8_t *rd = zd_rr_rdata(&j->set[i], &rl);
            zd_fmt_rr(s, owner, j->ttl, j->type, rd, rl, j->type == 47 && name_text_of(c, j->next_name, c->ntext) ? c->ntext : NULL);
        }
        if (s->oom || (s->len && c->sink->line(c->sink->ud, s->p, s->len) != 0)) {
            emsg(c->err, c->errlen, "the output cannot be written");
            return false;
        }
    }
    if (j->nres) c->st->rrsets_signed++;
    /* BIND 9.20 signset(): the TTL of the RRSIG RRs is the TTL of the RRset, but not more than the validity */
    const uint32_t validity = c->p->expiration - c->p->inception;
    const uint32_t sig_ttl = j->ttl < validity ? j->ttl : validity;
    for (uint16_t i = 0; i < j->nres; i++) {
        const zs_res_t *r = &j->res[i];
        zd_str_reset(s);
        zd_fmt_rrsig(s, owner, sig_ttl, &r->h, c->signer_text);
        if (s->oom || c->sink->line(c->sink->ud, s->p, s->len) != 0) {
            emsg(c->err, c->errlen, "the output cannot be written");
            return false;
        }
        if (r->own) c->st->sigs_new++;
        else c->st->sigs_kept++;
        if (r->vstate > 0) c->st->sigs_verified++;
        if (r->vstate < 0) c->st->sigs_verify_failed++;
        if (c->st->earliest_expiration == 0 || zd_serial_gt(c->st->earliest_expiration, r->h.expiration)) c->st->earliest_expiration = r->h.expiration;
        if (c->p->zonemd) {                                          /* the RRSIG RR in wire form for the digest */
            uint8_t hdr[18 + 256];
            size_t hl = zd_rrsig_header(&r->h, hdr);
            size_t rdl = hl + r->h.sig_len;
            uint8_t *rd = malloc(rdl);
            if (!rd) { emsg(c->err, c->errlen, "out of memory"); return false; }
            memcpy(rd, hdr, hl);
            memcpy(rd + hl, r->h.sig, r->h.sig_len);
            if (c->nzm_own == c->zm_own_cap) {
                size_t nc = c->zm_own_cap ? c->zm_own_cap * 2 : 1024;
                zone_canon_rr_t *no = realloc(c->zm_own, nc * sizeof(*no));
                if (!no) { free(rd); emsg(c->err, c->errlen, "out of memory"); return false; }
                c->zm_own = no;
                c->zm_own_cap = nc;
            }
            bool ok = zd_make_rr(&c->zm_own[c->nzm_own], j->set[0].wire, zd_rr_owner_len(&j->set[0]), 46, sig_ttl, rd, rdl);
            free(rd);
            if (!ok || !zm_push(c, c->zm_own[c->nzm_own].wire, c->zm_own[c->nzm_own].len)) { emsg(c->err, c->errlen, "out of memory"); return false; }
            c->nzm_own++;
        }
    }
    return true;
}

static void job_release(zs_job_t *j) {
    for (uint16_t i = 0; i < j->nres; i++)
        if (j->res[i].own) free(j->res[i].sig);
    free(j->res);
    j->res = NULL;
    j->nres = 0;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the zone                                                                                                        */
/* ------------------------------------------------------------------------------------------------------------- */

static bool is_apex_name(const zs_ctx_t *c, const dns_record_t *r) { return domain_names_match_ci(r->name, c->domain); }

static size_t rec_index(const zs_ctx_t *c, const dns_record_t *r) {
    if (r >= c->arena->records && r < c->arena->records + c->arena->count) return (size_t)(r - c->arena->records);
    return 0;
}

static bool replace_ds(zs_ctx_t *c);

/* collect the RRs, set the SOA serial, give each RRset one TTL, classify the names */
static bool collect(zs_ctx_t *c, zd_zone_t *z) {
    const zone_arena_t *a = c->arena;
    size_t cap = a->count ? a->count : 1;
    c->rrs = calloc(cap, sizeof(*c->rrs));
    c->cand_rr = calloc(cap, sizeof(*c->cand_rr));
    c->patched = calloc(cap, sizeof(*c->patched));
    c->dk_in = calloc(cap, sizeof(*c->dk_in));
    if (!c->rrs || !c->cand_rr || !c->patched || !c->dk_in) { emsg(c->err, c->errlen, "out of memory"); return false; }
    size_t zonemd_in = 0, chain_in = 0;
    bool have_soa = false;
    for (size_t i = 0; i < a->count; i++) {
        const dns_record_t *r = &a->records[i];
        if (r->class_val != 0 && r->class_val != 1) {
            emsg(c->err, c->errlen, "%s %s: only class IN can be signed", r->name, dns_type_to_string(r->type_code));
            return false;
        }
        bool apex = is_apex_name(c, r);
        if (r->type_code == 47 || r->type_code == 50 || r->type_code == 51) { chain_in++; continue; }
        if (apex && r->type_code == 63) { zonemd_in++; continue; }
        if (apex && r->type_code == 48) {
            if (!c->dnskey_ttl_set) { c->dnskey_ttl = r->ttl_value; c->dnskey_ttl_set = true; }
            if (!zone_canon_rr(r, &c->dk_in[c->n_dk_in])) { emsg(c->err, c->errlen, "%s DNSKEY: the record cannot be encoded", r->name); return false; }
            c->n_dk_in++;
            continue;
        }
        const dns_record_t *use = r;
        if (apex && r->type_code == 6) {
            if (have_soa) { emsg(c->err, c->errlen, "the zone has more than one SOA record"); return false; }
            have_soa = true;
            uint32_t old = 0;
            if (!dns_record_soa_serial(r, &old)) { emsg(c->err, c->errlen, "the SOA serial cannot be read"); return false; }
            c->st->serial_old = old;
            uint32_t nw = old;
            if (c->p->serial_mode != ZS_SERIAL_KEEP) {
                time_t tt = (time_t)c->p->now;
                struct tm tm;
                gmtime_r(&tt, &tm);
                uint32_t date = (uint32_t)((tm.tm_year + 1900) * 1000000 + (tm.tm_mon + 1) * 10000 + tm.tm_mday * 100);
                nw = zs_next_serial(c->p->serial_mode, old, c->p->now, date);
                if ((c->p->serial_mode == ZS_SERIAL_UNIXTIME && !zd_serial_gt(c->p->now, old)) || (c->p->serial_mode == ZS_SERIAL_DATE && !zd_serial_gt(date, old)))
                    warnf(c, "Serial number would not advance, using increment method instead");
                if (nw == old || (uint32_t)(nw - old) > 0x7fffffffU) warnf(c, "Serial number not advanced, zone may not transfer");
                if (r->generic_data || r->rdata_count < 7 || !r->rdata) { emsg(c->err, c->errlen, "the SOA is in the generic form: its serial cannot be changed"); return false; }
                c->soa_copy = *r;
                for (int k = 0; k < r->rdata_count && k < MAX_RDATA; k++) c->soa_rd[k] = r->rdata[k];
                snprintf(c->soa_serial_text, sizeof(c->soa_serial_text), "%u", nw);
                c->soa_rd[2] = c->soa_serial_text;
                c->soa_copy.rdata = c->soa_rd;
                c->soa_copy.is_cached = false;
                use = &c->soa_copy;
            }
            c->st->serial_new = nw;
        }
        if (r->type_code == 46) {
            if (!zone_canon_rr(use, &c->cand_rr[c->ncand_rr])) { emsg(c->err, c->errlen, "%s RRSIG: the record cannot be encoded", r->name); return false; }
            c->ncand_rr++;
            continue;
        }
        zone_canon_rr_t rr;
        if (!zone_canon_rr(use, &rr)) { emsg(c->err, c->errlen, "%s %s: the record cannot be encoded", r->name, dns_type_to_string(r->type_code)); return false; }
        c->rrs[c->nrr++] = rr;
    }
    if (!have_soa) { emsg(c->err, c->errlen, "the zone has no SOA record at the apex"); return false; }
    if (zonemd_in) warnf(c, "the ZONEMD of the input is %s", c->p->zonemd ? "made again" : "removed (--zonemd makes a new one)");
    if (chain_in) warnf(c, "%zu NSEC / NSEC3 / NSEC3PARAM records of the input are made again", chain_in);
    zd_sort_rrs(c->rrs, c->nrr);
    zd_sort_rrs(c->cand_rr, c->ncand_rr);

    /* one TTL for an RRset: the TTL of its first RR in the file (BIND 9.20: "TTL set to prior TTL"; RFC 2181 section 5.2 says there is one) */
    for (size_t i = 0; i < c->nrr;) {
        size_t ol = zd_rr_owner_len(&c->rrs[i]);
        uint16_t t = zd_rr_type(&c->rrs[i]);
        size_t e = i + 1;
        while (e < c->nrr && zd_rr_owner_len(&c->rrs[e]) == ol && memcmp(c->rrs[e].wire, c->rrs[i].wire, ol) == 0 && zd_rr_type(&c->rrs[e]) == t) e++;
        size_t first = i;
        for (size_t k = i + 1; k < e; k++)
            if (rec_index(c, c->rrs[k].rec) < rec_index(c, c->rrs[first].rec)) first = k;
        uint32_t ttl = zd_rr_ttl(&c->rrs[first]);
        bool mismatch = false;
        for (size_t k = i; k < e; k++)
            if (zd_rr_ttl(&c->rrs[k]) != ttl) mismatch = true;
        if (mismatch) {
            c->st->ttl_mismatches++;
            warnf(c, "%s %s: the RRs have different TTLs, the TTL of the first (%u) is used", c->rrs[first].rec->name, dns_type_to_string(t), ttl);
        }
        if (c->p->maxttl_set && ttl > c->p->maxttl) ttl = c->p->maxttl;                        /* -M (BIND rrset_cleanup()) */
        for (size_t k = i; k < e; k++) {
            if (zd_rr_ttl(&c->rrs[k]) == ttl) continue;
            dns_record_t *cp = &c->patched[c->npatched++];
            *cp = *c->rrs[k].rec;
            cp->ttl_value = ttl;
            c->rrs[k].rec = cp;
            wr32((uint8_t *)c->rrs[k].wire + ol + 4, ttl);
        }
        i = e;
    }
    if (c->p->maxttl_set && c->dnskey_ttl_set && c->dnskey_ttl > c->p->maxttl) c->dnskey_ttl = c->p->maxttl;
    if (c->p->generate_ds && c->p->dsload && !replace_ds(c)) return false;
    for (size_t i = 1; i < c->nrr; i++) {
        zone_canon_wire_t x = { c->rrs[i - 1].wire, c->rrs[i - 1].len }, y = { c->rrs[i].wire, c->rrs[i].len };
        if (zone_canon_wire_cmp(&x, &y) == 0) c->st->duplicates++;
    }
    if (c->st->duplicates) warnf(c, "%zu duplicate RRs of the input are written once", c->st->duplicates);
    return zd_zone_build(z, c->rrs, c->nrr, c->apex, c->apex_len, c->err, c->errlen);
}

/* -g: the DS RRset of each delegation is the one of the DS directory (BIND add_ds(): the DS RRs of the input go, the TTL of the new ones is the TTL of the NS RRset; none found: the
 * delegation has no DS RRset any more) */
static bool replace_ds(zs_ctx_t *c) {
    zd_zone_t z0;
    if (!zd_zone_build(&z0, c->rrs, c->nrr, c->apex, c->apex_len, c->err, c->errlen)) return false;
    bool *del = calloc(z0.nnames ? z0.nnames : 1, sizeof(*del));
    size_t total = 0;
    struct { const dns_record_t *const *recs; size_t n; uint32_t ttl; } *got = calloc(z0.nnames ? z0.nnames : 1, sizeof(*got));
    if (!del || !got) { free(del); free(got); zd_zone_free(&z0); emsg(c->err, c->errlen, "out of memory"); return false; }
    for (size_t i = 0; i < z0.nnames; i++) {
        const zd_name_t *nm = &z0.names[i];
        if (nm->kind != ZD_DELEG) continue;
        del[i] = true;
        for (size_t k = nm->first; k < nm->first + nm->n; k++)
            if (zd_rr_type(&c->rrs[k]) == 2) { got[i].ttl = zd_rr_ttl(&c->rrs[k]); break; }
        got[i].n = c->p->dsload(c->p->dsload_ud, c->rrs[nm->first].rec->name, &got[i].recs);
        total += got[i].n;
    }
    dns_record_t *dsrec = calloc(total ? total : 1, sizeof(*dsrec));
    zone_canon_rr_t *nrrs = calloc(c->nrr + total + 1, sizeof(*nrrs));
    if (!dsrec || !nrrs) { free(dsrec); free(nrrs); free(del); free(got); zd_zone_free(&z0); emsg(c->err, c->errlen, "out of memory"); return false; }
    size_t m = 0, nd = 0;
    for (size_t i = 0; i < z0.nnames; i++) {
        const zd_name_t *nm = &z0.names[i];
        for (size_t k = nm->first; k < nm->first + nm->n; k++) {
            if (del[i] && zd_rr_type(&c->rrs[k]) == 43) { free(c->rrs[k].wire); continue; }             /* the DS RRs of the input go */
            nrrs[m++] = c->rrs[k];
        }
        for (size_t d = 0; d < got[i].n; d++) {
            dns_record_t *cp = &dsrec[nd++];
            *cp = *got[i].recs[d];
            cp->ttl_value = c->p->maxttl_set && got[i].ttl > c->p->maxttl ? c->p->maxttl : got[i].ttl;
            if (!zone_canon_rr(cp, &nrrs[m])) { emsg(c->err, c->errlen, "%s DS: the record cannot be encoded", cp->name); free(del); free(got); free(dsrec); zd_zone_free(&z0); free(nrrs); return false; }
            m++;
        }
    }
    c->ds_recs = dsrec;
    free(c->rrs);
    c->rrs = nrrs;
    c->nrr = m;
    zd_sort_rrs(c->rrs, c->nrr);
    zd_zone_free(&z0);
    free(del);
    free(got);
    return true;
}

static bool find_apex_soa(zs_ctx_t *c) {
    for (size_t i = 0; i < c->z.nnames; i++) {
        const zd_name_t *nm = &c->z.names[i];
        if (!nm->apex) continue;
        for (size_t k = nm->first; k < nm->first + nm->n; k++)
            if (zd_rr_type(&c->rrs[k]) == 6) {
                size_t rl;
                const uint8_t *rd = zd_rr_rdata(&c->rrs[k], &rl);
                if (rl < 22) return false;
                c->soa_ttl = zd_rr_ttl(&c->rrs[k]);
                c->soa_minimum = rd32(rd + rl - 4);
                return true;
            }
    }
    return false;
}

/* a key-signing key as BIND counts it (dnssec-signzone isksk()): the SEP flag, or named with -k */
static bool key_is_ksk(const zs_key_t *k) { return (k->flags & ZD_KEYFLAG_SEP) || k->ksk_forced; }

/* The keys that sign, the keys the zone has, and the roles (BIND 9.20 dnssec-signzone main(): loadzonekeys(), loadexplicitkeys(), warnifallksk()).  Called when the zone is read. */
/* The chain the zone will have (BIND 9.20 dnssec-signzone set_nsec3params(), remove_records()): what the input has and what is asked for */
static bool resolve_chain(zs_ctx_t *c) {
    zs_params_t *p = &c->pc;
    const zone_arena_t *a = c->arena;
    for (size_t i = 0; i < a->count; i++) {
        const dns_record_t *r = &a->records[i];
        if (r->type_code == 47) c->in_nsec++;
        if (r->type_code != 51 || !is_apex_name(c, r)) continue;
        c->in_n3p_any++;
        zone_canon_rr_t rr;
        if (!zone_canon_rr(r, &rr)) continue;
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(&rr, &rl);
        if (!c->in_n3p && rl >= 5 && rd[0] == 1 && rd[1] == 0 && (size_t)rd[4] + 5 == rl) {          /* the first NSEC3PARAM with a supported hash and flags 0 */
            c->in_n3p = true;
            c->in_n3p_iter = (uint16_t)((unsigned)rd[2] << 8 | rd[3]);
            c->in_n3p_salt_len = rd[4];
            memcpy(c->in_n3p_salt, rd + 5, rd[4]);
        }
        free(rr.wire);
    }
    if (c->in_n3p)                                    /* the flags of the chain: the NSEC3 RRs that have the parameters */
        for (size_t i = 0; i < a->count && !c->in_n3_flags_known; i++) {
            const dns_record_t *r = &a->records[i];
            if (r->type_code != 50) continue;
            zone_canon_rr_t rr;
            if (!zone_canon_rr(r, &rr)) continue;
            size_t rl;
            const uint8_t *rd = zd_rr_rdata(&rr, &rl);
            if (rl >= 6 && rd[0] == 1 && (size_t)rd[4] + 6 <= rl && rd[4] == c->in_n3p_salt_len && memcmp(rd + 5, c->in_n3p_salt, rd[4]) == 0 &&
                (uint16_t)((unsigned)rd[2] << 8 | rd[3]) == c->in_n3p_iter) {
                c->in_n3_flags_known = true;
                c->in_n3_flags = rd[1];
            }
            free(rr.wire);
        }
    bool set_salt = p->nsec3;                         /* -3 sets the salt, '-' is "no salt" */
    if (p->update_chain && !p->optout_set && !p->iter_set && !set_salt) {
        p->nsec3 = false;                             /* -u alone: the zone goes back to NSEC */
    } else if (c->in_n3p) {
        p->nsec3 = true;
        if (!p->update_chain && set_salt) {
            if (p->salt_len != c->in_n3p_salt_len || memcmp(p->salt, c->in_n3p_salt, p->salt_len) != 0) {
                emsg(c->err, c->errlen, "An NSEC3 chain exists with a different salt. Use -u to update it.");
                return false;
            }
        } else if (!set_salt) {
            p->salt_len = c->in_n3p_salt_len;
            memcpy(p->salt, c->in_n3p_salt, c->in_n3p_salt_len);
        }
        if (!p->update_chain && p->iter_set) {
            if (p->iterations != c->in_n3p_iter) { emsg(c->err, c->errlen, "An NSEC3 chain exists with different iterations. Use -u to update it."); return false; }
        } else if (!p->iter_set) {
            p->iterations = c->in_n3p_iter;
        }
        if (c->in_n3_flags_known) {
            if (!p->update_chain && p->optout_set) {
                if ((p->optout ? 1u : 0u) != c->in_n3_flags) {
                    bool had = (c->in_n3_flags & 1) != 0;
                    emsg(c->err, c->errlen, "An NSEC3 chain exists with%s OPTOUT. Use -u -%s to %s it.", had ? "" : "out", had ? "AA" : "A", had ? "clear" : "set");
                    return false;
                }
            } else if (!p->optout_set) {
                p->optout = (c->in_n3_flags & 1) != 0;
            }
        }
    }
    if (p->nsec3 && c->in_nsec && !p->update_chain) { emsg(c->err, c->errlen, "Zone contains NSEC records.  Use -u to update to NSEC3."); return false; }
    if (!p->nsec3 && c->in_n3p_any && !p->update_chain) { emsg(c->err, c->errlen, "Zone contains NSEC3 chains.  Use -u to update to NSEC."); return false; }
    if (!p->nsec3) { p->optout = false; p->salt_len = 0; p->iterations = 0; }
    if (p->nsec3 && p->iterations > ZS_NSEC3_MAX_ITERATIONS) { emsg(c->err, c->errlen, "NSEC3 iterations too big.  Maximum iterations allowed %d.", ZS_NSEC3_MAX_ITERATIONS); return false; }
    return true;
}

/* BIND 9.20 dnssec-signzone writeset(): the keys of the key list (the keys that sign or are named, the keys of the DNSKEY RRset) that are not revoked; a key that is not a key-signing key only
 * when no key-signing key of its algorithm is there beside a zone-signing key.  The sink gets the DNSKEY RDATA of each, then a call with NULL. */
static bool emit_dskeys(zs_ctx_t *c) {
    if (!c->sink->dskey || c->nkeys == 0) return true;
    uint32_t ttl = c->soa_ttl < c->soa_minimum ? c->soa_ttl : c->soa_minimum;                  /* BIND zone_soa_min_ttl */
    if (c->p->maxttl_set && ttl > c->p->maxttl) ttl = c->p->maxttl;
    size_t cap = c->nkeys + c->n_dk_in + 1, n = 0;
    struct { const uint8_t *rd; size_t len; uint8_t alg; uint16_t tag; bool ksk, revoked; } *l = calloc(cap, sizeof(*l));
    if (!l) { emsg(c->err, c->errlen, "out of memory"); return false; }
    for (size_t i = 0; i < c->nkeys; i++) {
        const zs_key_t *k = &c->keys[i];
        l[n].rd = k->dnskey; l[n].len = k->dnskey_len; l[n].alg = k->alg; l[n].tag = k->tag; l[n].ksk = key_is_ksk(k); l[n].revoked = (k->flags & ZD_KEYFLAG_REVOKE) != 0;
        n++;
    }
    for (size_t i = 0; i < c->n_dk_in; i++) {
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(&c->dk_in[i], &rl);
        if (rl < 5 || rd[2] != 3) continue;
        uint16_t tag = dns_dnssec_key_tag(rd, rl);
        bool seen = false;
        for (size_t j = 0; j < n; j++) if (l[j].alg == rd[3] && l[j].tag == tag) seen = true;
        if (seen || !(((unsigned)rd[0] << 8 | rd[1]) & ZD_KEYFLAG_ZONE)) continue;
        unsigned fl = (unsigned)rd[0] << 8 | rd[1];
        l[n].rd = rd; l[n].len = rl; l[n].alg = rd[3]; l[n].tag = tag; l[n].ksk = (fl & ZD_KEYFLAG_SEP) != 0; l[n].revoked = (fl & ZD_KEYFLAG_REVOKE) != 0;
        n++;
    }
    bool ok = true;
    for (size_t i = 0; i < n && ok; i++) {
        if (l[i].revoked) continue;
        bool have_ksk = l[i].ksk, have_non_ksk = !l[i].ksk;
        for (size_t j = 0; j < n; j++) {
            if (l[j].alg != l[i].alg || l[j].revoked) continue;
            if (l[j].ksk) have_ksk = true; else have_non_ksk = true;
        }
        if (have_ksk && have_non_ksk && !l[i].ksk) continue;
        if (c->sink->dskey(c->sink->ud, l[i].rd, l[i].len, ttl) != 0) { emsg(c->err, c->errlen, "the DS set cannot be written"); ok = false; }
    }
    if (ok && c->sink->dskey(c->sink->ud, NULL, 0, ttl) != 0) { emsg(c->err, c->errlen, "the DS set cannot be written"); ok = false; }
    free(l);
    return ok;
}

static bool setup_keys(zs_ctx_t *c) {
    const zs_params_t *p = c->p;
    if (p->nkeys > ZS_MAX_KEYS) { emsg(c->err, c->errlen, "no keys, or more than %d", ZS_MAX_KEYS); return false; }
    c->keys = p->keys;
    c->nkeys = p->nkeys;
    if (p->nkeys == 0 && p->keyload) {
        /* no keys named: the keys of the DNSKEY RRset of the zone that have a private key (loadzonekeys()) */
        for (size_t i = 0; i < c->n_dk_in && c->nown < ZS_MAX_KEYS; i++) {
            size_t rl;
            const uint8_t *rd = zd_rr_rdata(&c->dk_in[i], &rl);
            if (rl < 5 || rd[2] != 3 || !(((unsigned)rd[0] << 8 | rd[1]) & ZD_KEYFLAG_ZONE)) continue;
            uint16_t tag = dns_dnssec_key_tag(rd, rl);
            bool seen = false;
            for (size_t j = 0; j < c->nown; j++) if (c->own[j].alg == rd[3] && c->own[j].tag == tag) seen = true;
            if (seen) continue;
            if (c->p->keyload(c->p->keyload_ud, rd[3], tag, rd, rl, &c->own[c->nown])) c->nown++;
        }
        c->keys = c->own;
        c->nkeys = c->nown;
    }
    if (c->nkeys == 0) {
        if (!p->no_check) { emsg(c->err, c->errlen, "No signing keys specified or found."); return false; }
        warnf(c, "No keys specified or found");
    }
    bool nonksk_in_zone = false;
    for (size_t i = 0; i < c->nkeys; i++) {
        const zs_key_t *k = &c->keys[i];
        for (size_t j = i + 1; j < c->nkeys; j++)
            if (c->keys[j].alg == k->alg && c->keys[j].tag == k->tag) {
                emsg(c->err, c->errlen, "two keys have the algorithm %u and the key tag %u", k->alg, k->tag);
                return false;
            }
        if (!k->published) continue;
        if (!dns_dnssec_alg_can_sign(k->alg)) { emsg(c->err, c->errlen, "algorithm %u cannot be used for signing", k->alg); return false; }
        if (p->add_keys && !(k->flags & ZD_KEYFLAG_SEP)) nonksk_in_zone = true;
        if (k->published && !(k->flags & ZD_KEYFLAG_REVOKE) && key_is_ksk(k)) c->ksk_of_alg[k->alg] = true;
    }
    /* the DNSKEY RRset of the zone: BIND signs the one the input has (the keys named are not added to it) */
    if (c->n_dk_in == 0 && !(p->add_keys && c->nkeys)) { emsg(c->err, c->errlen, "failed to find keys at the zone apex: not found"); return false; }
    for (size_t i = 0; i < c->n_dk_in; i++) {
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(&c->dk_in[i], &rl);
        if (rl < 5) continue;
        unsigned fl = (unsigned)rd[0] << 8 | rd[1];
        if (!(fl & ZD_KEYFLAG_SEP)) nonksk_in_zone = true;
        if ((fl & ZD_KEYFLAG_ZONE) && !(fl & ZD_KEYFLAG_REVOKE) && (fl & ZD_KEYFLAG_SEP)) c->ksk_of_alg[rd[3]] = true;
    }
    /* BIND 9.20 dnssec-signzone warnifallksk(): the DNSKEY RRset has a key without the SEP flag, or -z says the flag is to be ignored (-k plays no part here) */
    if (!nonksk_in_zone && p->mode != ZS_MODE_CSK) {
        if (!p->no_check) { emsg(c->err, c->errlen, "No non-KSK DNSKEY found; supply a ZSK or use '-z'."); return false; }
        warnf(c, "No non-KSK DNSKEY found; supply a ZSK or use '-z'.");
    }
    /* BIND 9.20 dnssec-signzone signset(): which of the signing keys signs what.  iszsk(): -z, or no key-signing key; isksk(): the SEP flag or -k.  A revoked key signs the DNSKEY RRset only (RFC 5011
     * section 2.1).  The DNSKEY, CDS and CDNSKEY RRsets of the apex: a key signs when it is a key-signing key, or when no key-signing key of its algorithm (not revoked; named, or in the DNSKEY RRset) exists,
     * or when it is a zone-signing key and -x is not set. */
    for (size_t i = 0; i < c->nkeys; i++) {
        const zs_key_t *k = &c->keys[i];
        if (!k->active) continue;
        if (!k->pkey) { emsg(c->err, c->errlen, "the active key %u has no private key", k->tag); return false; }
        bool ksk = key_is_ksk(k), revoked = (k->flags & ZD_KEYFLAG_REVOKE) != 0, zsk = p->mode == ZS_MODE_CSK || !ksk;
        if (!revoked && zsk) c->sign_norm[c->n_norm++] = i;
        bool have_ksk = ksk || c->ksk_of_alg[k->alg];
        if (ksk || !have_ksk || (zsk && p->mode != ZS_MODE_SPLIT)) {
            c->sign_dk[c->n_dk++] = i;
            if (!revoked) c->sign_cds[c->n_cds++] = i;
        }
    }
    if (!zd_serial_gt(p->expiration, p->inception)) { emsg(c->err, c->errlen, "the expiration is not after the inception"); return false; }
    if (p->jitter >= (uint32_t)(p->expiration - p->inception)) { emsg(c->err, c->errlen, "the jitter is not less than the validity"); return false; }
    return true;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* building the jobs                                                                                               */
/* ------------------------------------------------------------------------------------------------------------- */

#define ZS_TYPES_CAP 65600

/* the types of a name for its NSEC / NSEC3 bitmap (RFC 4034 section 4.1.2, RFC 5155 section 3.2.1); the apex has the types the engine adds */
static size_t name_types(const zs_ctx_t *c, const zd_name_t *nm, bool nsec3, uint16_t *types) {
    size_t n = 0;
    for (size_t k = nm->first; k < nm->first + nm->n; k++) {
        uint16_t t = zd_rr_type(&c->rrs[k]);
        if (n > 0 && types[n - 1] == t) continue;
        if (nm->kind == ZD_DELEG && t != 2 && t != 43) continue;           /* the delegation NS and what the parent has: DS (RFC 4034 section 4.1.2) */
        types[n++] = t;
    }
    bool signed_rrset = nm->kind == ZD_AUTH || nm->has_ds;
    if (nm->apex) {
        types[n++] = 48;                                               /* DNSKEY */
        if (c->p->nsec3) types[n++] = 51;                              /* NSEC3PARAM */
        if (c->p->zonemd) types[n++] = 63;                             /* ZONEMD */
    }
    if (!nsec3) {                                                      /* an NSEC is signed, so the name has an RRSIG; NSEC3 is at another owner */
        types[n++] = 47;
        signed_rrset = true;
    }
    if (signed_rrset) types[n++] = 46;
    for (size_t i = 1; i < n; i++) {                                   /* a name has few types: insertion sort */
        uint16_t v = types[i];
        size_t j = i;
        while (j > 0 && types[j - 1] > v) { types[j] = types[j - 1]; j--; }
        types[j] = v;
    }
    size_t m = 0;
    for (size_t i = 0; i < n; i++)
        if (m == 0 || types[m - 1] != types[i]) types[m++] = types[i];
    return m;
}

static bool add_data_jobs(zs_ctx_t *c, size_t ni) {
    const zd_name_t *nm = &c->z.names[ni];
    size_t k = nm->first, end = nm->first + nm->n;
    while (k < end) {
        uint16_t t = zd_rr_type(&c->rrs[k]);
        /* BIND 9.20 dnssec-signzone signname(): a DS RRset at a name that is no delegation, and a DNSKEY RRset away from the apex, stop the run */
        if (nm->kind == ZD_AUTH && t == 43) { emsg(c->err, c->errlen, "'%s': found DS RRset without NS RRset", c->rrs[k].rec->name); return false; }
        if (nm->kind != ZD_OCCLUDED && t == 48 && !nm->apex) { emsg(c->err, c->errlen, "'%s': Non-apex DNSKEY RRset", c->rrs[k].rec->name); return false; }
        size_t e = k + 1;
        while (e < end && zd_rr_type(&c->rrs[e]) == t) e++;
        zs_job_t *j = job_add(c);
        if (!j) return false;
        j->set = &c->rrs[k];
        j->n = (uint32_t)(e - k);
        j->ttl = zd_rr_ttl(&c->rrs[k]);
        j->name = (uint32_t)ni;
        j->type = t;
        j->labels = nm->labels;
        if (nm->kind == ZD_AUTH) j->flags |= JF_SIGN;
        if (nm->apex && (t == 59 || t == 60)) j->flags |= JF_DNSKEY;      /* RFC 7344 section 4.1: signed with a key that is in both the DNSKEY and DS RRsets; the engine does not know the DS RRset: it takes the keys that sign the DNSKEY RRset (BIND 9.20 -x: the key-signing keys only, measured) */
        if (nm->kind == ZD_DELEG && t == 43) j->flags |= JF_SIGN;       /* RFC 4035 section 2.2: the parent signs DS, never the delegation NS */
        k = e;
    }
    return true;
}

/* the jobs of one name from `from` on, in type order (a name has few RRsets: insertion sort) */
static void sort_jobs_by_type(zs_ctx_t *c, size_t from) {
    for (size_t i = from + 1; i < c->njobs; i++) {
        zs_job_t v = c->jobs[i];
        size_t j = i;
        while (j > from && c->jobs[j - 1].type > v.type) { c->jobs[j] = c->jobs[j - 1]; j--; }
        c->jobs[j] = v;
    }
}

static zs_job_t *add_gen_job(zs_ctx_t *c, uint32_t name, const zone_canon_rr_t *set, uint32_t n, uint16_t type, uint32_t ttl, uint8_t labels) {
    zs_job_t *j = job_add(c);
    if (!j) return NULL;
    j->set = set;
    j->n = n;
    j->ttl = ttl;
    j->name = name;
    j->type = type;
    j->labels = labels;
    j->flags = JF_GEN | JF_SIGN;
    return j;
}

static int rr_cmp_sorted(const void *a, const void *b) {
    const zone_canon_rr_t *x = a, *y = b;
    zone_canon_wire_t wx = { x->wire, x->len }, wy = { y->wire, y->len };
    return zone_canon_wire_cmp(&wx, &wy);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the run                                                                                                         */
/* ------------------------------------------------------------------------------------------------------------- */

static void ctx_free(zs_ctx_t *c) {
    zone_canon_free(c->rrs, c->nrr);
    zone_canon_free(c->cand_rr, c->ncand_rr);
    free(c->cand);
    free(c->patched);
    free(c->ds_recs);
    zone_canon_free(c->dk_in, c->n_dk_in);
    free(c->kn);
    for (size_t i = 0; i < c->nkn_pub; i++) EVP_PKEY_free(c->kn_pub[i]);
    free(c->kn_pub);
    for (size_t i = 0; i < c->nown; i++) zs_key_clear(&c->own[i]);
    zd_zone_free(&c->z);
    for (size_t i = 0; i < c->ngen; i++) free((void *)c->gen[i].wire);
    free(c->gen);
    for (size_t i = 0; i < c->njobs; i++) {
        job_release(&c->jobs[i]);
        free(c->jobs[i].owner_text);
    }
    free(c->jobs);
    free(c->recs_tmp);
    free(c->zm);
    for (size_t i = 0; i < c->nzm_own; i++) free((void *)c->zm_own[i].wire);
    free(c->zm_own);
}

static bool prepare_names(zs_ctx_t *c) {
    long al = write_uncompressed_name(c->apex, 0, sizeof(c->apex), c->domain);
    if (al < 0) { emsg(c->err, c->errlen, "the zone name is not a domain name"); return false; }
    c->apex_len = (size_t)al;
    /* the apex as it is written in the output: the case the caller gave it for the owners, lower case for the signer name of an RRSIG */
    uint8_t ow[256];
    long ol = write_uncompressed_name_ext(ow, 0, sizeof(ow), c->domain, false);
    if (ol < 0 || zd_name_text(ow, (size_t)ol, c->domain_abs, sizeof(c->domain_abs)) == 0 ||
        zd_name_text(c->apex, c->apex_len, c->signer_text, sizeof(c->signer_text)) == 0) {
        emsg(c->err, c->errlen, "the zone name cannot be written");
        return false;
    }
    c->domain = c->domain_abs;
    return true;
}

/* the keys that the RRSIGs of the input may name, as BIND's key list has them: the keys that sign, the keys of the DNSKEY RRset (public keys, if no private key was found for them), and the
 * key files of the key directory for the other keys that signatures name */
static bool build_kn(zs_ctx_t *c) {
    size_t cap = c->nkeys + c->n_dk_in + c->ncand + 1;
    c->kn = calloc(cap, sizeof(*c->kn));
    c->kn_pub = calloc(cap, sizeof(*c->kn_pub));
    if (!c->kn || !c->kn_pub) { emsg(c->err, c->errlen, "out of memory"); return false; }
    for (size_t i = 0; i < c->nkeys; i++) {
        const zs_key_t *k = &c->keys[i];
        zs_kn_t *n = &c->kn[c->nkn++];
        n->alg = k->alg; n->tag = k->tag; n->flags = k->flags; n->pub = k->pub;
        n->signing = k->active; n->published = k->published; n->pubonly = !k->pkey;
        n->zone_key = (k->flags & ZD_KEYFLAG_ZONE) != 0; n->active_now = !k->inactive; n->key_idx = i;
    }
    for (size_t i = 0; i < c->n_dk_in; i++) {
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(&c->dk_in[i], &rl);
        if (rl < 5 || rd[2] != 3 || kn_find(c, rd[3], dns_dnssec_key_tag(rd, rl))) continue;
        char em[160];
        EVP_PKEY *pub = dns_dnssec_pubkey_from_dnskey(rd, rl, em, sizeof(em));
        if (!pub) continue;                                      /* a key that is not a key: the signatures that name it are orphans */
        c->kn_pub[c->nkn_pub++] = pub;
        zs_kn_t *n = &c->kn[c->nkn++];
        n->alg = rd[3]; n->tag = dns_dnssec_key_tag(rd, rl); n->flags = (uint16_t)((unsigned)rd[0] << 8 | rd[1]); n->pub = pub;
        n->published = true; n->pubonly = true; n->zone_key = (n->flags & ZD_KEYFLAG_ZONE) != 0;
        /* a key that BIND has from the DNSKEY RRset alone has no timing metadata and is not active (dns_dnssec_keyactive(): -Q drops its signatures); with no key named, its key file was
         * read (loadzonekeys()): the metadata are those of the file */
        n->active_now = false;
        if (c->keys == c->own && c->p->keyfind) {
            uint8_t kr[DNSSEC_DNSKEY_RDATA_MAX];
            size_t krl = sizeof(kr);
            bool priv = false, act = false;
            if (c->p->keyfind(c->p->keyfind_ud, n->alg, n->tag, kr, &krl, &priv, &act)) n->active_now = act;
        }
    }
    if (c->p->keyfind) {
        uint8_t last_alg = 0;
        uint16_t last_tag = 0;
        bool have_last = false;
        for (size_t i = 0; i < c->ncand; i++) {
            size_t rl;
            const uint8_t *rd = zd_rr_rdata(c->cand[i].rr, &rl);
            zd_rrsig_t h;
            if (!zd_rrsig_parse(rd, rl, &h) || (have_last && h.alg == last_alg && h.tag == last_tag) || kn_find(c, h.alg, h.tag)) continue;
            last_alg = h.alg; last_tag = h.tag; have_last = true;       /* (the candidates are sorted by owner: the same key twice in a row is looked for once) */
            uint8_t kr[DNSSEC_DNSKEY_RDATA_MAX];
            size_t krl = sizeof(kr);
            bool priv = false, act = true;
            if (!c->p->keyfind(c->p->keyfind_ud, h.alg, h.tag, kr, &krl, &priv, &act) || krl < 5 || kr[2] != 3 || kr[3] != h.alg) continue;
            char em[160];
            EVP_PKEY *pub = dns_dnssec_pubkey_from_dnskey(kr, krl, em, sizeof(em));
            if (!pub) continue;
            c->kn_pub[c->nkn_pub++] = pub;
            zs_kn_t *n = &c->kn[c->nkn++];
            n->alg = h.alg; n->tag = h.tag; n->flags = (uint16_t)((unsigned)kr[0] << 8 | kr[1]); n->pub = pub;
            n->published = false; n->pubonly = !priv; n->zone_key = (n->flags & ZD_KEYFLAG_ZONE) != 0; n->active_now = act;
        }
    }
    return true;
}

static bool build_candidates(zs_ctx_t *c) {
    c->cand = calloc(c->ncand_rr ? c->ncand_rr : 1, sizeof(*c->cand));
    c->recs_tmp = calloc(c->nrr ? c->nrr : 1, sizeof(*c->recs_tmp));
    if (!c->cand || !c->recs_tmp) { emsg(c->err, c->errlen, "out of memory"); return false; }
    c->ncand = zd_sig_index(c->cand_rr, c->ncand_rr, c->cand, NULL);     /* an RRSIG that cannot be read is dropped */
    return true;
}

/* the ZONEMD of the signed zone (RFC 8976 section 3.3.1): the digest of everything written, then the RRset and its signatures */
static bool finish_zonemd(zs_ctx_t *c, zd_str_t *s, zs_worker_t *w) {
    for (size_t i = 0; i < c->nrr; i++)
        if (!zm_push(c, c->rrs[i].wire, c->rrs[i].len)) { emsg(c->err, c->errlen, "out of memory"); return false; }
    for (size_t i = 0; i < c->ngen; i++)
        if (zd_rr_type(&c->gen[i]) != 63 && !zm_push(c, c->gen[i].wire, c->gen[i].len)) { emsg(c->err, c->errlen, "out of memory"); return false; }
    if (c->nzm > 1) qsort(c->zm, c->nzm, sizeof(*c->zm), zone_canon_wire_cmp);
    uint8_t rd[6 + 64];
    unsigned int dl = 0;
    if (!zone_canon_wire_digest(c->zm, c->nzm, (uint8_t)c->p->zonemd, rd + 6, &dl)) { emsg(c->err, c->errlen, "the ZONEMD digest cannot be computed"); return false; }
    wr32(rd, c->st->serial_new);
    rd[4] = 1;                                  /* scheme SIMPLE (RFC 8976 section 2.2.2) */
    rd[5] = (uint8_t)c->p->zonemd;              /* hash algorithm: 1 SHA-384, 2 SHA-512 (section 2.2.3) */
    zone_canon_rr_t *rr = NULL;
    if (!gen_add(c, c->apex, c->apex_len, 63, c->soa_ttl, rd, 6 + dl, &rr)) { emsg(c->err, c->errlen, "out of memory"); return false; }
    zs_job_t j;
    memset(&j, 0, sizeof(j));
    j.set = rr;
    j.n = 1;
    j.ttl = c->soa_ttl;
    j.name = UINT32_MAX;
    j.type = 63;
    j.labels = zd_rrsig_labels(c->apex, c->apex_len);
    j.flags = JF_GEN | JF_SIGN;
    j.owner_text = (char *)c->domain;

    do_job(w, &j);
    bool ok = emit_job(c, &j, s);
    j.owner_text = NULL;
    job_release(&j);
    return ok;
}

int zs_sign_zone(const zone_arena_t *arena, const char *domain, const zs_params_t *p, const zs_sink_t *sink, zs_stats_t *st, char *err, size_t errlen) {
    zs_ctx_t *c = calloc(1, sizeof(*c));
    if (!c) { emsg(err, errlen, "out of memory"); return -1; }
    if (errlen) err[0] = '\0';
    memset(st, 0, sizeof(*st));
    c->pc = *p;
    c->p = &c->pc;                                                   /* the parameters as resolve_chain() makes them */
    p = c->p;
    c->arena = arena;
    c->domain = domain;
    c->sink = sink;
    c->st = st;
    c->err = err;
    c->errlen = errlen;
    int rc = -1;
    zs_worker_t mw = { .c = c };
    zd_str_t s;
    zd_str_init(&s);
    uint16_t *types = NULL;
    zd_n3_t *n3 = NULL;
    size_t nn3 = 0;

    if (p->zonemd != 0 && p->zonemd != 1 && p->zonemd != 2) { emsg(err, errlen, "ZONEMD: the hash algorithm is 1 (SHA-384) or 2 (SHA-512)"); goto out; }
    if (!prepare_names(c) || !collect(c, &c->z) || !resolve_chain(c) || !setup_keys(c)) goto out;
    st->nsec3 = p->nsec3;
    st->optout = p->optout;
    if (!find_apex_soa(c)) { emsg(err, errlen, "the SOA record is not complete"); goto out; }
    if (!emit_dskeys(c)) goto out;
    c->nsec_ttl = c->soa_ttl < c->soa_minimum ? c->soa_ttl : c->soa_minimum;     /* RFC 9077 sections 3.1 - 3.3 (BIND 9.20: the same) */
    if (p->maxttl_set && c->nsec_ttl > p->maxttl) c->nsec_ttl = p->maxttl;
    if (!build_candidates(c) || !build_kn(c)) goto out;
    types = malloc(ZS_TYPES_CAP * sizeof(*types));
    uint8_t *bm = malloc(ZD_BITMAP_MAX + 16);
    if (!types || !bm) { free(bm); emsg(err, errlen, "out of memory"); goto out; }

    /* ---- the generated RRs first (the array moves while it grows; the jobs point into it afterwards) ---- */
    /* the DNSKEY RRset: the input's (BIND keeps it as it is: the keys named are not added; TTL: the input's), and with smart signing (-S) the published keys it lacks (BIND: -T, else the SOA TTL) */
    uint32_t dk_ttl = c->dnskey_ttl_set ? c->dnskey_ttl : p->dnskey_ttl_set ? p->dnskey_ttl : c->soa_ttl;
    size_t dk_first = c->ngen, ndk = 0;
    for (size_t i = 0; i < c->n_dk_in; i++) {
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(&c->dk_in[i], &rl);
        if (!gen_add(c, c->apex, c->apex_len, 48, dk_ttl, rd, rl, NULL)) { free(bm); emsg(err, errlen, "out of memory"); goto out; }
        ndk++;
    }
    if (p->add_keys)
        for (size_t i = 0; i < c->nkeys; i++) {
            if (!c->keys[i].published) continue;
            bool have = false;
            for (size_t j = 0; j < c->n_dk_in && !have; j++) {
                size_t rl;
                const uint8_t *rd = zd_rr_rdata(&c->dk_in[j], &rl);
                have = rl == c->keys[i].dnskey_len && memcmp(rd, c->keys[i].dnskey, rl) == 0;
            }
            if (have) continue;
            if (!gen_add(c, c->apex, c->apex_len, 48, dk_ttl, c->keys[i].dnskey, c->keys[i].dnskey_len, NULL)) { free(bm); emsg(err, errlen, "out of memory"); goto out; }
            ndk++;
        }
    qsort(c->gen + dk_first, ndk, sizeof(*c->gen), rr_cmp_sorted);
    size_t n3p_idx = 0, nsec_first = 0, n3_first = 0;
    if (p->nsec3) {
        uint8_t rd[5 + 255];
        rd[0] = 1;
        rd[1] = 0;                              /* flags 0: RFC 5155 section 4.1.2 */
        wr16(rd + 2, p->iterations);
        rd[4] = p->salt_len;
        memcpy(rd + 5, p->salt, p->salt_len);
        n3p_idx = c->ngen;
        if (!gen_add(c, c->apex, c->apex_len, 51, 0, rd, 5 + (size_t)p->salt_len, NULL)) { free(bm); emsg(err, errlen, "out of memory"); goto out; }   /* TTL 0: BIND 9.20 (G1-D10) */
        if (!zd_nsec3_set(&c->z, p->optout, p->salt, p->salt_len, p->iterations, &n3, &nn3, err, errlen)) { free(bm); goto out; }
        n3_first = c->ngen;
        for (size_t i = 0; i < nn3; i++) {
            uint8_t rdn[5 + 255 + 1 + 20 + ZD_BITMAP_MAX];
            size_t w = 0;
            rdn[w++] = 1;
            rdn[w++] = p->optout ? 1 : 0;
            wr16(rdn + w, p->iterations);
            w += 2;
            rdn[w++] = p->salt_len;
            memcpy(rdn + w, p->salt, p->salt_len);
            w += p->salt_len;
            rdn[w++] = 20;
            memcpy(rdn + w, n3[(i + 1) % nn3].hash, 20);
            w += 20;
            size_t nt = n3[i].name_idx >= 0 ? name_types(c, &c->z.names[n3[i].name_idx], true, types) : 0;
            w += zd_bitmap_encode(types, nt, rdn + w);
            char lab[33];
            zd_n3_label(n3[i].hash, lab);
            uint8_t ow[1 + 32 + 256];
            ow[0] = 32;
            for (int k = 0; k < 32; k++) ow[1 + k] = (uint8_t)((lab[k] >= 'A' && lab[k] <= 'Z') ? lab[k] + 32 : lab[k]);
            memcpy(ow + 33, c->apex, c->apex_len);
            if (!gen_add(c, ow, 33 + c->apex_len, 50, c->nsec_ttl, rdn, w, NULL)) { free(bm); emsg(err, errlen, "out of memory"); goto out; }
        }
        st->nsec_records = nn3;
    } else {
        size_t cnt = 0;
        for (size_t i = 0; i < c->z.nnames; i++)
            if (c->z.names[i].kind != ZD_OCCLUDED) cnt++;
        nsec_first = c->ngen;
        size_t *idx = malloc((cnt + 1) * sizeof(*idx)), q = 0;
        if (!idx) { free(bm); emsg(err, errlen, "out of memory"); goto out; }
        for (size_t i = 0; i < c->z.nnames; i++)
            if (c->z.names[i].kind != ZD_OCCLUDED) idx[q++] = i;
        for (q = 0; q < cnt; q++) {
            const zd_name_t *nm = &c->z.names[idx[q]];
            const zd_name_t *nx = &c->z.names[idx[(q + 1) % cnt]];
            uint8_t rdn[256 + ZD_BITMAP_MAX];
            long nl = write_uncompressed_name_ext(rdn, 0, 256, c->rrs[nx->first].rec->name, false);    /* RFC 6840 section 5.1: the next name keeps its case */
            if (nl < 0) { free(idx); free(bm); emsg(err, errlen, "%s: the name cannot be written", c->rrs[nx->first].rec->name); goto out; }
            size_t nt = name_types(c, nm, false, types);
            size_t bl = zd_bitmap_encode(types, nt, bm);
            memcpy(rdn + nl, bm, bl);
            if (!gen_add(c, nm->wire, nm->wlen, 47, c->nsec_ttl, rdn, (size_t)nl + bl, NULL)) { free(idx); free(bm); emsg(err, errlen, "out of memory"); goto out; }
        }
        free(idx);
        st->nsec_records = cnt;
    }
    free(bm);

    /* ---- the jobs, in the canonical order of the names ---- */
    uint8_t apex_labels = zd_rrsig_labels(c->apex, c->apex_len);
    size_t nq = 0;
    for (size_t ni = 0; ni < c->z.nnames; ni++) {
        const zd_name_t *nm = &c->z.names[ni];
        size_t from = c->njobs;
        if (!add_data_jobs(c, ni)) { if (!err[0]) emsg(err, errlen, "out of memory"); goto out; }
        if (nm->kind != ZD_OCCLUDED) {
            if (nm->apex) {
                zs_job_t *j = add_gen_job(c, (uint32_t)ni, &c->gen[dk_first], (uint32_t)ndk, 48, dk_ttl, apex_labels);
                if (!j) { emsg(err, errlen, "out of memory"); goto out; }
                j->flags |= JF_DNSKEY;
                if (p->nsec3 && !add_gen_job(c, (uint32_t)ni, &c->gen[n3p_idx], 1, 51, 0, apex_labels)) { emsg(err, errlen, "out of memory"); goto out; }
            }
            if (!p->nsec3) {
                size_t qi = nq++, nx_name = ni;
                for (size_t t = (ni + 1) % c->z.nnames, steps = 0; steps < c->z.nnames; t = (t + 1) % c->z.nnames, steps++)
                    if (c->z.names[t].kind != ZD_OCCLUDED) { nx_name = t; break; }
                zs_job_t *j = add_gen_job(c, (uint32_t)ni, &c->gen[nsec_first + qi], 1, 47, c->nsec_ttl, nm->labels);
                if (!j) { emsg(err, errlen, "out of memory"); goto out; }
                j->next_name = (uint32_t)nx_name;
            }
        }
        sort_jobs_by_type(c, from);
    }
    for (size_t i = 0; i < nn3; i++) {
        zs_job_t *j = add_gen_job(c, UINT32_MAX, &c->gen[n3_first + i], 1, 50, c->nsec_ttl, (uint8_t)(apex_labels + 1));
        char lab[33];
        zd_n3_label(n3[i].hash, lab);
        size_t tl = 32 + 1 + strlen(c->domain_abs) + 1;
        if (j) j->owner_text = malloc(tl);
        if (!j || !j->owner_text) { emsg(err, errlen, "out of memory"); goto out; }
        snprintf(j->owner_text, tl, "%s.%s", lab, c->domain_abs[1] == '\0' ? "" : c->domain_abs);       /* (the root zone: "LABEL.") */
    }

    /* ---- sign and write, a chunk at a time ---- */
    for (size_t a = 0; a < c->njobs; a += ZS_CHUNK) {
        size_t b = a + ZS_CHUNK < c->njobs ? a + ZS_CHUNK : c->njobs;
        if (!run_chunk(c, &mw, a, b)) { emsg(err, errlen, "out of memory"); goto out; }
        for (size_t i = a; i < b; i++) {
            if (!emit_job(c, &c->jobs[i], &s)) goto out;
            job_release(&c->jobs[i]);
        }
    }
    if (p->zonemd && !finish_zonemd(c, &s, &mw)) goto out;
    st->sigs_dropped = c->ncand_rr;
    for (size_t i = 0; i < c->ncand; i++)
        if (c->cand[i].used && st->sigs_dropped > 0) st->sigs_dropped--;
    rc = 0;
out:
    free(types);
    free(n3);
    free(mw.buf);
    zd_str_free(&s);
    ctx_free(c);
    free(c);
    return rc;
}
