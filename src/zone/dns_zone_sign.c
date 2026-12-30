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
     * RFC 5011 section 2.1: the REVOKE bit (bit 8) marks a key that is on its way out; BIND lets an active revoked key sign the DNSKEY RRset (and nothing else), so it is no error here.  Only the SEP bit (bit 15) and the ADT bit
     * (bit 14, draft-ietf-dnsop-delext-14 section 6.1) are free. */
    if (!(flags & ZD_KEYFLAG_ZONE) || (flags & ~(unsigned)(ZD_KEYFLAG_ZONE | ZD_KEYFLAG_REVOKE | ZD_KEYFLAG_SEP | ZD_KEYFLAG_ADT))) {
        emsg(err, errlen, "DNSKEY flags %u: %s", (unsigned)flags,
             !(flags & ZD_KEYFLAG_ZONE) ? "the Zone Key bit (bit 7) is 0: RFC 4034 section 2.1.1 says such a key MUST NOT verify an RRSIG" :
                                                   "bits other than Zone Key, REVOKE, ADT and SEP are reserved (RFC 4034 section 2.1.1, draft-ietf-dnsop-delext section 6.1)");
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

/* a key-signing key as BIND counts it (dnssec-signzone isksk()): the SEP flag, or named with -k; a key that took the place of another one (zs_key_replace()) has the role of that place instead of its SEP flag */
static bool place_is_ksk(const zs_key_t *k) { return k->place == ZS_PLACE_NONE ? (k->flags & ZD_KEYFLAG_SEP) != 0 : k->place == ZS_PLACE_KSK; }
static bool key_is_ksk(const zs_key_t *k) { return k->ksk_forced || place_is_ksk(k); }

void zs_key_replace(zs_key_t *nk, const zs_key_t *old) {
    nk->place = place_is_ksk(old) ? ZS_PLACE_KSK : ZS_PLACE_ZSK;
    nk->ksk_forced |= old->ksk_forced;
}

/* RFC 4034 appendix B: a key tag is no name of a key, two keys can have the same one.  The same key is the same DNSKEY RDATA */
static bool same_rdata(const uint8_t *a, size_t al, const uint8_t *b, size_t bl) { return al == bl && memcmp(a, b, al) == 0; }

/* Is the key (alg, tag, RDATA) the key k of the key list?  BIND 9.20 has one key of an algorithm and key tag in its list (addkey(), loadexplicitkeys()), and so have we for the keys that are
 * named by key files, whose names are the algorithm and the key tag; keys that come with their text (p->keys_distinct) are told apart by the keys themselves. */
static bool in_list_as(const zs_params_t *p, const zs_key_t *k, uint8_t alg, uint16_t tag, const uint8_t *rd, size_t rl) {
    return k->alg == alg && k->tag == tag && (!p->keys_distinct || same_rdata(k->dnskey, k->dnskey_len, rd, rl));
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
    const zs_key_t *elsewhere; /* the key that had to sign and is kept elsewhere (fail is set) */
} zs_job_t;

/* a key as the retention of the signatures of the input knows it (BIND's key list: the keys named, the keys of the DNSKEY RRset, the key files that signatures name).  The first nkeys are the
 * keys of the context, in their order */
typedef struct {
    uint8_t alg;
    uint16_t tag, flags;
    EVP_PKEY *pub;             /* not owned */
    bool signing;              /* issigningkey(): signs (a key with its private key that was named or found for the zone) */
    bool published;            /* ispublishedkey() */
    bool pubonly;              /* no private key: an "offline" key, its signatures are kept whatever they are (not when nsign is not 0) */
    size_t sign1, nsign;       /* the signing keys with its algorithm and key tag: the first (index), how many */
    unsigned nth;              /* the keys before it with its algorithm and key tag: the first ZD_SAME_TAG_MAX are tried for a signature */
    bool zone_key;             /* iszonekey(): the Zone Key bit */
    bool nofile;               /* a zone key that BIND does not take for offline (dns_dnsseckey_t pubkey): it was looked for in the key directory, and it has no .key file there, or its
                                * private key file says it is kept elsewhere (BIND loads such a file) */
    bool active_now;           /* dns_dnssec_keyactive() */
    const uint8_t *rd;         /* the DNSKEY RDATA (not owned) */
    size_t rl;
} zs_kn_t;

typedef struct zs_ctx {
    const zs_params_t *p;
    const zone_arena_t *arena;
    const char *domain;
    char apex_rec[DNS_NAME_TEXT_SIZE];   /* the apex as the owners of the records are written (dns_name_normalize()): domain has the escapes of BIND's text */
    uint8_t apex[256];
    size_t apex_len;
    char domain_abs[ZD_NAME_TEXT_MAX];
    char otext[ZD_NAME_TEXT_MAX], ntext[ZD_NAME_TEXT_MAX];      /* the owner text and the next-name text of the RRset being written */
    char rtext[ZD_NAME_TEXT_MAX];                               /* the owner text of the records of an RRset of the input (its own case, see rrset_owner_text()) */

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
    bool in_n3_flags_known;    /* the zone has an NSEC3 RR at the hash of the apex (BIND set_nsec3params()) */
    uint8_t in_n3_flags;       /* its flags */
    uint8_t n3_flags;          /* the flags the NSEC3 RRs get: BIND keeps all the bits the apex NSEC3 had unless -A says otherwise */
    dns_record_t *ds_recs;     /* the DS records -g put in */
    zone_canon_rr_t *dk_in;    /* the DNSKEY RRs of the input apex (canonical wire form; the RRset is kept, BIND; smart signing changes it) */
    size_t n_dk_in, dk_cap;
    zone_canon_rr_t *cds_in, *cdk_in;      /* smart signing: the CDS and CDNSKEY RRs of the input apex (they are made again from the keys) */
    size_t n_cds_in, n_cdk_in;
    uint32_t cds_ttl, cdk_ttl;
    zone_canon_rr_t *fin_cds, *fin_cdk;    /* the CDS and CDNSKEY RRs after the sync update */
    size_t n_fin_cds, n_fin_cdk;
    uint32_t fin_cds_ttl, fin_cdk_ttl;
    zs_key_t *kcopy;           /* smart signing: the key list (shallow copies: the keys belong to p->keys, p->repo and own) */
    zs_key_t *kpub;            /* smart signing: the keys of the DNSKEY RRset with no private key that their key file says are published (only the DNSKEY RDATA is used) */
    size_t n_kpub;
    bool zone_loaded;          /* the private keys of the zone's DNSKEYs were looked for (BIND loadzonekeys(): no key is an argument, or -S) */
    const dns_record_t **name_rec;   /* per name of z: the record of the input that came first (BIND keeps the case of the name that created the node: the first one read) */
    zs_key_t own[ZS_MAX_KEYS]; /* the keys that keyload found for the DNSKEYs of the zone */
    size_t nown;
    const zs_key_t *keys;      /* the keys that sign: p->keys, or own */
    size_t nkeys;
    bool zone_pub;             /* the DNSKEY RRset has a zone key of an algorithm BIND reads: it is in BIND's key list, a public key at least (zone_keys()) */
    bool nokeys;               /* BIND's key list is empty: no key signs, none named, none in the DNSKEY RRset (BIND nokeys: "No signing keys specified or found.", no dsset-) */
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

    size_t *sign_norm, n_norm;     /* the keys that sign the RRsets that are neither of the next two */
    size_t *sign_dk, n_dk;         /* the apex DNSKEY RRset */
    size_t *sign_cds, n_cds;       /* the apex CDS and CDNSKEY RRsets: the DNSKEY keys that are not revoked */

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

/* The first key an RRSIG of the input may name (BIND keythatsigned(): the keys that are named or in the zone, else a key file of the key directory), from the one at `from` on */
static const zs_kn_t *kn_find(const zs_ctx_t *c, size_t from, uint8_t alg, uint16_t tag) {
    for (size_t i = from; i < c->nkn; i++)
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

/* The key that made an RRSIG of the input.  RFC 4034 appendix B: the key tag "is used to limit the possible candidate keys, but it does not uniquely identify a DNSKEY record"; RFC 4035 section 5.3.1: when more than one DNSKEY matches, each is
 * tried.  With one key of the algorithm and key tag it is that key (whatever its state: what becomes of the signature is do_job()'s business).  With several (the first ZD_SAME_TAG_MAX are
 * looked at, build_kn() says so when there are more) it is the one the signature verifies with.  When it verifies with none (the RRset has changed), it cannot be said whose it is: *unowned is set when
 * one of them signs, else it is a key that is offline, as with one key.
 * (BIND 9.20 takes the first key of its list, whose signature it is or not: a good signature of the second key "failed to verify", and the first key signs once more.) */
static const zs_kn_t *kn_owner(zs_worker_t *w, const zs_job_t *j, const zd_rrsig_t *h, bool *unowned) {
    const zs_ctx_t *c = w->c;
    const zs_kn_t *first = kn_find(c, 0, h->alg, h->tag);
    *unowned = false;
    bool signing = false;
    if (!first || !kn_find(c, (size_t)(first - c->kn) + 1, h->alg, h->tag)) return first;
    for (const zs_kn_t *k = first; k; k = kn_find(c, (size_t)(k - c->kn) + 1, h->alg, h->tag)) {
        if (k->nth < ZD_SAME_TAG_MAX && sig_verifies(w, j, k, h)) return k;
        if (k->signing) signing = true;
    }
    *unowned = signing;
    return first;
}

/* a new signature of the RRset by the key (BIND signwithkey()): the validity, the jitter; false with j->fail set */
static bool sign_new(zs_worker_t *w, zs_job_t *j, const zs_key_t *k, size_t *rcap) {
    zs_ctx_t *c = w->c;
    if (!k->pkey) { j->elsewhere = k; j->fail = "not a private key"; return false; }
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

/* what do_job() knows of a key and the RRset */
typedef struct {
    bool good;                 /* it has a signature that verifies and is not due */
    bool signed_by;            /* it has a signature that is kept */
    bool again;                /* it is to make one (BIND: resign) */
} zs_ks_t;

/* The key that makes the signature of a key without a private key, or of one of several that cannot be told, again: BIND's key of the algorithm and key tag, the first of its list, whether its role
 * covers the RRset or not.  Keys that are told apart by themselves may be several that sign: NULL when one of them signs the RRset by its role (kl), else the first */
static const zs_kn_t *heir(const zs_ctx_t *c, const zs_kn_t *kn, const size_t *kl, size_t nk) {
    if (!kn->nsign) return NULL;
    for (size_t i = 0; i < nk && c->p->keys_distinct && kn->nsign > 1; i++)
        if (c->kn[kl[i]].alg == kn->alg && c->kn[kl[i]].tag == kn->tag) return NULL;
    return &c->kn[kn->sign1];
}

/* BIND makes a new signature for each one of a key that is due, also when the key has another one that is not (key files; not for one that is not this key's: do_job()) */
static bool has_due_own(zs_worker_t *w, const zs_job_t *j, size_t lo, size_t hi, const zs_kn_t *kn) {
    const zs_ctx_t *c = w->c;
    for (size_t ci = lo; ci < hi; ci++) {
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(c->cand[ci].rr, &rl);
        zd_rrsig_t h;
        if (!zd_rrsig_parse(rd, rl, &h) || h.alg != kn->alg || h.tag != kn->tag || zd_serial_gt(h.inception, c->p->now) || zd_serial_gt(h.inception, h.expiration)) continue;
        if ((zd_serial_gt(c->p->now + c->p->refresh, h.expiration) || h.orig_ttl != j->ttl) && sig_verifies(w, j, kn, &h)) return true;
    }
    return false;
}

static bool keep_sig(zs_job_t *j, zd_sigent_t *cd, const zd_rrsig_t *h, size_t *rcap) {
    zs_res_t *r = res_add(j, 0, rcap);
    if (!r) { j->fail = "out of memory"; return false; }
    r->h = *h;
    r->sig = (uint8_t *)h->sig;
    r->own = false;
    r->vstate = 0;
    cd->used = 1;
    return true;
}

/* BIND 9.20 dnssec-signzone signset(): each RRSIG of the input is kept or dropped by the key that made it (a key of the signing set: kept while it is good and not due, made again
 * otherwise; a key of the zone that does not sign: kept while it is good and not due, without a private key (offline) kept whatever it is; a key that is not known: kept while it is
 * not expired unless -R), then every signing key whose role covers the RRset and that has no signature left signs it.
 * With keys of the same algorithm and key tag BIND's list has one key for the signatures of both.  A signature of the other one that is good and not due is kept (the one difference); any other
 * one is not that of an offline key: the key that signs makes it again, as BIND's does.
 * All good signatures of a key are kept, as BIND does.  A key makes at most one new signature of an RRset, and none in place of one that is not its own when it has a good one.  (BIND makes one for each
 * that it drops: when one of two such keys is withdrawn, its signatures count as bad ones of the key that stays, which then has two, with ECDSA for ever.)  In place of a due one of its own beside a
 * good one it makes a new one as BIND does; not with the keys that are told apart by themselves (keys_distinct): there a second signature goes when it is due. */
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
    zs_ks_t *ks = calloc(c->nkn ? c->nkn : 1, sizeof(*ks));
    if (!ks) { j->fail = "out of memory"; return; }
    for (size_t ci = lo; ci < hi && !j->fail; ci++) {
        zd_sigent_t *cd = &c->cand[ci];
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(cd->rr, &rl);
        zd_rrsig_t h;
        if (!zd_rrsig_parse(rd, rl, &h)) continue;
        bool future = zd_serial_gt(h.inception, now);
        bool apex_signer = h.signer_len == c->apex_len && zone_canon_name_wire_cmp(h.signer, h.signer_len, c->apex, c->apex_len) == 0;
        bool unowned = false;                              /* of one of several keys with this key tag, and of none of them as the RRset is now */
        const zs_kn_t *kn = apex_signer ? kn_owner(w, j, &h, &unowned) : NULL;
        bool expired = zd_serial_gt(now, h.expiration);
        bool refresh = zd_serial_gt(now + c->p->refresh, h.expiration);
        bool keep = false, good = false, resign = false;
        if (c->p->no_reuse) {
            /* everything is signed again (karidns extension): nothing is kept */
        } else if (zd_serial_gt(h.inception, h.expiration)) {
            /* dropped and not replaced: the validity period is invalid */
        } else if (!kn && !future) {
            /* dropped and not replaced: the private key of the signature is not to be found (BIND expecttofindkey()) */
        } else if (!kn || future) {
            keep = !expired && !c->p->remove_orphans;
        } else if (unowned) {
            kn = heir(c, kn, kl, nk);
            resign = kn != NULL;
        } else {
            if (!kn->active_now && c->p->remove_inactive) {
                keep = false;
            } else if (kn->signing) {
                good = !refresh && h.orig_ttl == j->ttl && sig_verifies(w, j, kn, &h);
                if (good) keep = true;
                else resign = true;
                if (resign && !c->p->keys_distinct) kn = &c->kn[kn->sign1];
            } else if (!kn->published && c->p->remove_orphans) {
                keep = false;
            } else if (kn->zone_key) {
                keep = !refresh && h.orig_ttl == j->ttl && sig_verifies(w, j, kn, &h);
                if (kn->pubonly && !kn->nsign && !kn->nofile) keep = true;
            } else if (!refresh) {
                keep = true;
            }
            if (!keep && kn->pubonly && kn->nsign && !kn->signing) {
                kn = heir(c, kn, kl, nk);
                resign = kn != NULL;
            }
        }
        zs_ks_t *s = kn ? &ks[kn - c->kn] : NULL;
        if (keep) {
            if (!keep_sig(j, cd, &h, &rcap)) break;
            if (s) s->signed_by = true;
            if (good) s->good = true;
        } else if (resign) {
            s->again = true;
        }
    }
    for (size_t i = 0; i < c->nkeys && !j->fail; i++) {     /* (the first keys of kn are the keys) */
        if (!ks[i].again || (ks[i].good && (c->p->keys_distinct || !has_due_own(w, j, lo, hi, &c->kn[i])))) continue;
        if (sign_new(w, j, &c->keys[i], &rcap)) ks[i].signed_by = true;
    }
    for (size_t ki = 0; ki < nk && !j->fail; ki++) {
        const zs_key_t *k = &c->keys[kl[ki]];
        if (ks[kl[ki]].signed_by) continue;
        if (!dkset && k->meta.has_pred) {                  /* BIND signset(): a key that takes over from a key that signs this RRset does not sign it yet (dnssec-keygen -S) */
            bool have_pre_sig = false;
            for (size_t qi = 0; qi < c->nkeys; qi++) {
                const zs_key_t *q = &c->keys[qi];
                if (q->alg != k->alg || q->tag != k->meta.pred || !(c->p->mode == ZS_MODE_CSK || !key_is_ksk(q)) || !q->meta.has_succ || q->meta.succ != k->tag) continue;
                if (ks[qi].signed_by) have_pre_sig = true;
            }
            if (have_pre_sig) continue;
        }
        sign_new(w, j, k, &rcap);
    }
    free(ks);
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

/* The record whose name is the name of the node: BIND (dns_db_findnode(), the rbtdb) keeps the name of the first record read for a node, so the case is that of the first one in the input
 * (A.example.com and a.example.com: A.example.com for both).  The RRs are sorted, qsort() does not keep equal names in the order of the input. */
static bool name_recs(zs_ctx_t *c) {
    free(c->name_rec);
    c->name_rec = calloc(c->z.nnames ? c->z.nnames : 1, sizeof(*c->name_rec));
    if (!c->name_rec) { emsg(c->err, c->errlen, "out of memory"); return false; }
    for (size_t i = 0; i < c->z.nnames; i++) {
        const zd_name_t *nm = &c->z.names[i];
        const dns_record_t *best = NULL;
        for (size_t k = nm->first; k < nm->first + nm->n; k++) {
            const dns_record_t *r = c->rrs[k].rec;
            if (r && r >= c->arena->records && r < c->arena->records + c->arena->count && (!best || r < best)) best = r;
        }
        if (!best) best = c->rrs[nm->first].rec;
        c->name_rec[i] = best;
    }
    return true;
}

/* the presentation text of the name of a record of the input, from its wire form (the text in the record is the lexer's input, not always its output) */
static bool name_text_of(zs_ctx_t *c, size_t name_idx, char *out) {
    const dns_record_t *r = c->name_rec[name_idx];
    uint8_t w[256];
    long wl = write_uncompressed_name_ext(w, 0, sizeof(w), r->name, false);
    return wl > 0 && zd_name_text(w, (size_t)wl, out, ZD_NAME_TEXT_MAX) > 0;
}

static const char *job_owner_text(zs_ctx_t *c, const zs_job_t *j);
static void sm_zone_name(const zs_ctx_t *c, char *out, size_t cap);
static const char *sm_alg(unsigned a, char *buf, size_t cap);

/* The owner of the records of an RRset of the input: BIND's rbtdb keeps the case of the owner with each RRset (the owner case of the rdataset header, set when the first RR of the type
 * was added), so a name written A.example.com. for an A RR and a.example.com. for a TXT RR is written so, while the RRSIGs and the NSEC RR of the name have the name of the node (the
 * first RR of the name).  Measured with 9.20.30 (tests/signzone/signzone_wild.zone: Wild, *.wild, *.WILD).  An RRset that has no record of the input has the name of the node. */
static const char *rrset_owner_text(zs_ctx_t *c, const zs_job_t *j) {
    const dns_record_t *best = NULL;
    for (uint32_t i = 0; i < j->n; i++) {
        const dns_record_t *r = j->set[i].rec;
        if (r && r >= c->arena->records && r < c->arena->records + c->arena->count && (!best || r < best)) best = r;
    }
    if (!best) return job_owner_text(c, j);
    uint8_t w[256];
    long wl = write_uncompressed_name_ext(w, 0, sizeof(w), best->name, false);
    if (wl <= 0 || zd_name_text(w, (size_t)wl, c->rtext, ZD_NAME_TEXT_MAX) == 0) return job_owner_text(c, j);
    return c->rtext;
}

static const char *job_owner_text(zs_ctx_t *c, const zs_job_t *j) {
    if (j->owner_text) return j->owner_text;
    if (!name_text_of(c, j->name, c->otext)) return "?";
    return c->otext;
}

/* The RRSIG RRs of an RRset are written in the order of their RDATA (RFC 4034 section 6.3: the algorithm, the times, the key tag, ... as left-justified octets): BIND keeps the
 * RDATAs of an RRset sorted, so what it writes does not depend on the order of the keys or of the key directory. */
static int res_rdata_cmp(const zs_res_t *x, const zs_res_t *y) {
    uint8_t hx[18 + 256], hy[18 + 256];
    size_t lx = zd_rrsig_header(&x->h, hx), ly = zd_rrsig_header(&y->h, hy);
    int r = memcmp(hx, hy, lx < ly ? lx : ly);
    if (r) return r;
    if (lx != ly) return lx < ly ? -1 : 1;
    size_t m = x->h.sig_len < y->h.sig_len ? x->h.sig_len : y->h.sig_len;
    r = memcmp(x->h.sig, y->h.sig, m);
    if (r) return r;
    return x->h.sig_len < y->h.sig_len ? -1 : x->h.sig_len > y->h.sig_len ? 1 : 0;
}

/* qsort(): by RDATA, of two equal ones the signature of the input first (emit_job() writes and counts the first) */
static int res_cmp(const void *a, const void *b) {
    const zs_res_t *x = a, *y = b;
    int r = res_rdata_cmp(x, y);
    return r ? r : (int)x->own - (int)y->own;
}

static bool emit_job(zs_ctx_t *c, zs_job_t *j, zd_str_t *s) {
    const char *owner = job_owner_text(c, j);
    if (j->fail && j->elsewhere) {                 /* (BIND's words: its OpenSSL says "failure" for ECDSA) */
        char zn[ZD_NAME_TEXT_MAX], an[24];
        sm_zone_name(c, zn, sizeof(zn));
        emsg(c->err, c->errlen, "dnskey '%s/%s/%u' failed to sign data: %s", zn, sm_alg(j->elsewhere->alg, an, sizeof(an)), (unsigned)j->elsewhere->tag,
             j->elsewhere->alg == DNSSEC_ALG_ECDSAP256SHA256 || j->elsewhere->alg == DNSSEC_ALG_ECDSAP384SHA384 ? "failure" : "not a private key");
        return false;
    }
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
        if (c->sink->rrset(c->sink->ud, rrset_owner_text(c, j), c->recs_tmp, m) != 0) {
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
    if (j->nres > 1) qsort(j->res, j->nres, sizeof(*j->res), res_cmp);
    for (uint16_t i = 0; i < j->nres; i++) {
        const zs_res_t *r = &j->res[i];
        /* an RRset has no two RRs with equal RDATA (RFC 2181 section 5; BIND keeps one): a deterministic algorithm makes the signature that was kept, or made, once more */
        if (i > 0 && res_rdata_cmp(r - 1, r) == 0) continue;
        /* the signer name of this RRSIG (RFC 4034 section 3.1.7): not always the apex, a signature that is not valid yet is kept whoever made it (do_job()).  The digest of a ZONEMD
         * covers the RDATA of the RRSIGs (RFC 8976 section 3.3.1), so the text must have the same name. */
        char signer[ZD_NAME_TEXT_MAX];
        if (zd_name_text(r->h.signer, r->h.signer_len, signer, sizeof(signer)) == 0) {
            emsg(c->err, c->errlen, "the signer name of an RRSIG cannot be written (%s %s)", owner, dns_type_to_string(j->type));
            return false;
        }
        zd_str_reset(s);
        zd_fmt_rrsig(s, owner, sig_ttl, &r->h, signer);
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

static bool is_apex_name(const zs_ctx_t *c, const dns_record_t *r) { return domain_names_match_ci(r->name, c->apex_rec); }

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
    c->dk_cap = cap;
    if (c->p->smart) {
        c->cds_in = calloc(cap, sizeof(*c->cds_in));
        c->cdk_in = calloc(cap, sizeof(*c->cdk_in));
        if (!c->cds_in || !c->cdk_in) { emsg(c->err, c->errlen, "out of memory"); return false; }
    }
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
        if (apex && r->type_code == 63 && c->p->zonemd) { zonemd_in++; continue; }       /* --zonemd makes a new one; without it the ZONEMD of the input is an RRset like any other (BIND signs it as it is) */
        if (c->p->smart && apex && (r->type_code == 59 || r->type_code == 60)) {       /* smart signing makes the CDS and CDNSKEY RRs of the apex from the keys: the input's are what the sync update starts from */
            bool cds = r->type_code == 59;
            zone_canon_rr_t *a1 = cds ? &c->cds_in[c->n_cds_in] : &c->cdk_in[c->n_cdk_in];
            if (!zone_canon_rr(r, a1)) { emsg(c->err, c->errlen, "%s %s: the record cannot be encoded", r->name, dns_type_to_string(r->type_code)); return false; }
            uint32_t t = c->p->maxttl_set && r->ttl_value > c->p->maxttl ? c->p->maxttl : r->ttl_value;
            if (cds) { if (c->n_cds_in++ == 0) c->cds_ttl = t; } else if (c->n_cdk_in++ == 0) c->cdk_ttl = t;
            continue;
        }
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
                uint32_t date = c->p->serial_date_base ? c->p->serial_date_base : (uint32_t)((tm.tm_year + 1900) * 1000000 + (tm.tm_mon + 1) * 10000 + tm.tm_mday * 100);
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
    if (zonemd_in) warnf(c, "the ZONEMD of the input is made again (--zonemd)");
    if (chain_in) warnf(c, "%zu NSEC / NSEC3 / NSEC3PARAM records of the input are made again", chain_in);
    zd_sort_rrs(c->rrs, c->nrr);
    zd_sort_rrs(c->cand_rr, c->ncand_rr);
    /* an RRSIG that is in the input twice is one RR (BIND: the load of the zone drops the second), also when it is made again: ECDSA would make two different ones of it */
    size_t ncand = 0;
    for (size_t i = 0; i < c->ncand_rr; i++) {
        if (ncand > 0) {
            zone_canon_wire_t x = { c->cand_rr[ncand - 1].wire, c->cand_rr[ncand - 1].len }, y = { c->cand_rr[i].wire, c->cand_rr[i].len };
            if (zone_canon_wire_cmp(&x, &y) == 0) { free(c->cand_rr[i].wire); c->st->duplicates++; continue; }
        }
        c->cand_rr[ncand++] = c->cand_rr[i];
    }
    c->ncand_rr = ncand;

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

/* -g: the DS RRset of each delegation is the one of the DS directory (BIND add_ds(): the DS RRs of the input go, the TTL of the new ones is the TTL of the NS RRset, at a delegation without NS
 * the one of the RRset that makes it; none found: the delegation has no DS RRset any more) */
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
            if (zone_cut_makes(zd_rr_type(&c->rrs[k]), false)) { got[i].ttl = zd_rr_ttl(&c->rrs[k]); break; }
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
            if (!zone_canon_rr(cp, &nrrs[m])) { emsg(c->err, c->errlen, "%s DS: the record cannot be encoded", cp->name ? cp->name : "(no name)"); free(del); free(got); free(dsrec); zd_zone_free(&z0); free(nrrs); return false; }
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

/* BIND 9.20 is_zone_key() (dnssec.c): the Zone Key bit and not the bit beside it (DNS_KEYFLAG_OWNERMASK: RFC 2535 section 3.1.2, reserved in RFC 4034 section 2.1.1) */
static bool zone_key_flags(unsigned fl) { return (fl & 0x0300u) == ZD_KEYFLAG_ZONE; }
/* RFC 4034 section 6.3 over the RDATA of two DNSKEY RRs (zone_canon_rr_t *const *) */
static int dk_rdata_cmp(const void *a, const void *b) {
    size_t al, bl;
    const uint8_t *ar = zd_rr_rdata(*(const zone_canon_rr_t *const *)a, &al), *br = zd_rr_rdata(*(const zone_canon_rr_t *const *)b, &bl);
    int r = memcmp(ar, br, al < bl ? al : bl);
    return r ? r : (al > bl) - (al < bl);
}
/* the DNSKEY RRs of the input in BIND's order (canonical), malloc'ed; NULL when memory runs out */
static const zone_canon_rr_t **dk_sorted(const zs_ctx_t *c) {
    const zone_canon_rr_t **o = malloc((c->n_dk_in ? c->n_dk_in : 1) * sizeof(*o));
    if (!o) return NULL;
    for (size_t i = 0; i < c->n_dk_in; i++) o[i] = &c->dk_in[i];
    qsort(o, c->n_dk_in, sizeof(*o), dk_rdata_cmp);
    return o;
}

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
        /* BIND walks the NSEC3PARAM RRset in its own order, the canonical order of the RDATA (RFC 4034 section 6.3), and takes the first with a supported hash and flags 0 */
        if (rl >= 5 && rd[0] == 1 && rd[1] == 0 && (size_t)rd[4] + 5 == rl) {
            bool better = !c->in_n3p;
            if (c->in_n3p) {
                size_t bl = 5 + (size_t)c->in_n3p_salt_len, m = rl < bl ? rl : bl;
                uint8_t cur[5 + 255];
                cur[0] = 1;
                cur[1] = 0;
                wr16(cur + 2, c->in_n3p_iter);
                cur[4] = c->in_n3p_salt_len;
                memcpy(cur + 5, c->in_n3p_salt, c->in_n3p_salt_len);
                int cmp = memcmp(rd, cur, m);
                better = cmp < 0 || (cmp == 0 && rl < bl);
            }
            if (better) {
                c->in_n3p = true;
                c->in_n3p_iter = (uint16_t)((unsigned)rd[2] << 8 | rd[3]);
                c->in_n3p_salt_len = rd[4];
                memcpy(c->in_n3p_salt, rd + 5, rd[4]);
            }
        }
        free(rr.wire);
    }
    if (c->in_n3p) {                                  /* the flags of the chain: those of the first NSEC3 RR (canonical order) at the hash of the apex, whatever its other fields are (BIND set_nsec3params()); none there: nothing is known */
        uint8_t ah[20];
        char lab[33];
        if (zd_nsec3_hash_name(c->apex, c->apex_len, c->in_n3p_salt, c->in_n3p_salt_len, c->in_n3p_iter, ah)) {
            zd_n3_label(ah, lab);
            bool found = false;
            uint8_t fbest[5 + 255 + 1 + 20];
            size_t fblen = 0;
            for (size_t i = 0; i < a->count; i++) {
                const dns_record_t *r = &a->records[i];
                if (r->type_code != 50) continue;
                zone_canon_rr_t rr;
                if (!zone_canon_rr(r, &rr)) continue;
                size_t rl, ol = zd_rr_owner_len(&rr);
                const uint8_t *rd = zd_rr_rdata(&rr, &rl);
                bool at_apex = ol == 33 + c->apex_len && rr.wire[0] == 32 && strncasecmp((const char *)rr.wire + 1, lab, 32) == 0 && memcmp(rr.wire + 33, c->apex, c->apex_len) == 0;
                if (at_apex && rl >= 2 && (!found || (rl <= sizeof(fbest) && memcmp(rd, fbest, rl < fblen ? rl : fblen) < 0))) {
                    found = true;
                    c->in_n3_flags_known = true;
                    c->in_n3_flags = rd[1];
                    fblen = rl < sizeof(fbest) ? rl : sizeof(fbest);
                    memcpy(fbest, rd, fblen);
                }
                free(rr.wire);
            }
        }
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
                c->n3_flags = c->in_n3_flags;
            }
        }
    }
    if (p->nsec3 && c->in_nsec && !p->update_chain) { emsg(c->err, c->errlen, "Zone contains NSEC records.  Use -u to update to NSEC3."); return false; }
    if (!p->nsec3 && c->in_n3p_any && !p->update_chain) { emsg(c->err, c->errlen, "Zone contains NSEC3 chains.  Use -u to update to NSEC."); return false; }
    if (!p->nsec3) { p->optout = false; p->salt_len = 0; p->iterations = 0; }
    if (!p->nsec3 || p->optout_set || !c->in_n3_flags_known) c->n3_flags = p->optout ? 1 : 0;
    return true;
}

/* BIND 9.20 dnssec-signzone writeset(): the keys of the key list (the keys that sign or are named, the keys of the DNSKEY RRset) that are not revoked; a key that is not a key-signing key only
 * when no key-signing key of its algorithm is there beside a zone-signing key.  The sink gets the DNSKEY RDATA of each, then a call with NULL. */
static bool emit_dskeys(zs_ctx_t *c) {
    if (!c->sink->dskey || c->nokeys) return true;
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
    /* then the zone keys of the RRset in its order, of the algorithms BIND reads (zone_keys()), as BIND writes them again (dst_key_todns()) */
    enum { CANON_MAX = 4 + 3 + 5 + 512 };       /* (the longest RSA key BIND reads; the other keys it reads are shorter) */
    const zone_canon_rr_t **o = dk_sorted(c);
    uint8_t *canon = malloc((c->n_dk_in ? c->n_dk_in : 1) * (size_t)CANON_MAX);
    if (!o || !canon) { free(o); free(canon); free(l); emsg(c->err, c->errlen, "out of memory"); return false; }
    for (size_t i = 0; i < c->n_dk_in; i++) {
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(o[i], &rl);
        if (rl < 5 || rd[2] != 3) continue;
        uint16_t tag = dns_dnssec_key_tag(rd, rl);
        bool seen = false;
        for (size_t j = 0; j < n; j++) if (l[j].alg == rd[3] && l[j].tag == tag && !c->p->keys_distinct) seen = true;
        unsigned fl = (unsigned)rd[0] << 8 | rd[1];
        if (seen || !zone_key_flags(fl) || !dns_dnssec_alg_bind_reads(rd[3])) continue;
        uint8_t *cr = canon + i * (size_t)CANON_MAX;
        const size_t cl = dns_dnssec_dnskey_bind_canon(rd, rl, cr, CANON_MAX);
        for (size_t j = 0; j < n && c->p->keys_distinct; j++) if (same_rdata(l[j].rd, l[j].len, cr, cl)) seen = true;      /* (told apart by the keys: in_list_as()) */
        if (cl == 0 || seen) continue;
        l[n].rd = cr; l[n].len = cl; l[n].alg = rd[3]; l[n].tag = tag; l[n].ksk = (fl & ZD_KEYFLAG_SEP) != 0; l[n].revoked = (fl & ZD_KEYFLAG_REVOKE) != 0;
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
    free(o);
    free(canon);
    free(l);
    return ok;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* smart signing (-S): BIND 9.20 dnssec-signzone build_final_keylist(), lib/dns/dnssec.c dns_dnssec_updatekeys() and dns_dnssec_syncupdate() */
/* ------------------------------------------------------------------------------------------------------------- */

enum { SM_ZONE = 0, SM_USER, SM_REPO, SM_ZONE_PUB };    /* where a key of the list came from (BIND dns_keysource_zoneapex, _user, _repository; SM_ZONE_PUB: a zoneapex key with no private key) */

typedef struct {
    zs_key_t k;                /* a shallow copy: pkey and pub belong to whoever holds the key; flags, dnskey, tag, ksk_forced, place and meta are the list's own */
    uint8_t src;
    bool force_pub, force_sign, hint_pub, hint_sign, hint_remove, dead;
    uint32_t prepublish;       /* the key is published and its activation is this many seconds away */
} sm_t;

static void infof(zs_ctx_t *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void infof(zs_ctx_t *c, const char *fmt, ...) {
    if (!c->sink->info) return;
    char buf[300];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    c->sink->info(c->sink->ud, buf);
}

/* the zone name as BIND's dns_name_format() writes it: without the final dot, "." for the root */
static void sm_zone_name(const zs_ctx_t *c, char *out, size_t cap) {
    snprintf(out, cap, "%s", c->domain);
    size_t n = strlen(out);
    if (n > 1 && out[n - 1] == '.') out[n - 1] = '\0';
}

static const char *sm_alg(unsigned a, char *buf, size_t cap) {
    const char *m = dns_dnssec_alg_mnemonic(a);
    if (m) snprintf(buf, cap, "%s", m);
    else snprintf(buf, cap, "%u", a);
    return buf;
}

/* "KSK", "ZSK" or "CSK": a key-signing key that is no zone-signing key (SEP flag set), a zone-signing key, or both (-k on a key without the SEP flag, a revoked zone-signing key) */
static const char *sm_role(const zs_key_t *k) {
    bool ksk = key_is_ksk(k), zsk = !place_is_ksk(k);
    return ksk ? (zsk ? "CSK" : "KSK") : "ZSK";
}

static int dk_find(const zs_ctx_t *c, const uint8_t *rd, size_t rl) {
    for (size_t i = 0; i < c->n_dk_in; i++) {
        size_t l;
        const uint8_t *r = zd_rr_rdata(&c->dk_in[i], &l);
        if (l == rl && memcmp(r, rd, rl) == 0) return (int)i;
    }
    return -1;
}

static bool dk_add(zs_ctx_t *c, const uint8_t *rd, size_t rl, uint32_t ttl) {
    if (dk_find(c, rd, rl) >= 0) return true;                   /* an RR that is there is added once */
    if (c->n_dk_in == c->dk_cap) {
        size_t nc = c->dk_cap ? c->dk_cap * 2 : 8;
        zone_canon_rr_t *n = realloc(c->dk_in, nc * sizeof(*n));
        if (!n) { emsg(c->err, c->errlen, "out of memory"); return false; }
        c->dk_in = n;
        c->dk_cap = nc;
    }
    if (!zd_make_rr(&c->dk_in[c->n_dk_in], c->apex, c->apex_len, 48, ttl, rd, rl)) { emsg(c->err, c->errlen, "out of memory"); return false; }
    c->n_dk_in++;
    if (!c->dnskey_ttl_set) { c->dnskey_ttl = ttl; c->dnskey_ttl_set = true; }          /* a new RRset has the TTL of the RR that made it (BIND, measured) */
    return true;
}

static void dk_remove(zs_ctx_t *c, const uint8_t *rd, size_t rl) {
    int i = dk_find(c, rd, rl);
    if (i < 0) return;
    free((void *)c->dk_in[i].wire);
    memmove(&c->dk_in[i], &c->dk_in[i + 1], (c->n_dk_in - (size_t)i - 1) * sizeof(*c->dk_in));
    c->n_dk_in--;
}

/* publish_key(): "Fetching" (and the delay of the activation to the DNSKEY TTL), then the DNSKEY RR joins the RRset */
static bool sm_publish(zs_ctx_t *c, sm_t *s, uint32_t ttl) {
    char zn[ZD_NAME_TEXT_MAX], an[24];
    sm_zone_name(c, zn, sizeof(zn));
    infof(c, "Fetching %s/%s/%u (%s) from key %s.", zn, sm_alg(s->k.alg, an, sizeof(an)), (unsigned)s->k.tag, sm_role(&s->k), s->src == SM_USER ? "file" : "repository");
    if (s->prepublish && ttl > s->prepublish) {
        infof(c, "Key %s/%s/%u: Delaying activation to match the DNSKEY TTL (%u).", zn, sm_alg(s->k.alg, an, sizeof(an)), (unsigned)s->k.tag, (unsigned)ttl);
        s->k.meta.has_activate = true;
        s->k.meta.activate = c->p->now + ttl;
    }
    return dk_add(c, s->k.dnskey, s->k.dnskey_len, ttl);
}

static void sm_remove(zs_ctx_t *c, const sm_t *s, const char *reason) {
    char zn[ZD_NAME_TEXT_MAX], an[24];
    sm_zone_name(c, zn, sizeof(zn));
    infof(c, "Removing %s key %s/%u/%s from DNSKEY RRset.", reason, zn, (unsigned)s->k.tag, sm_alg(s->k.alg, an, sizeof(an)));
    dk_remove(c, s->k.dnskey, s->k.dnskey_len);
}

/* the same key, as dst_key_pubcompare(..., match_revoked = true) and the flags without REVOKE say: algorithm, flags but the REVOKE bit, public key */
static bool sm_same_key(const zs_key_t *a, const zs_key_t *b) {
    if (a->dnskey_len != b->dnskey_len || a->alg != b->alg) return false;
    if ((a->flags & ~(unsigned)ZD_KEYFLAG_REVOKE) != (b->flags & ~(unsigned)ZD_KEYFLAG_REVOKE)) return false;
    return memcmp(a->dnskey + 4, b->dnskey + 4, a->dnskey_len - 4) == 0;
}

static void sm_set_flags(zs_key_t *k, uint16_t flags) {
    k->flags = flags;
    k->dnskey[0] = (uint8_t)(flags >> 8);
    k->dnskey[1] = (uint8_t)flags;
    k->tag = dns_dnssec_key_tag(k->dnskey, k->dnskey_len);              /* RFC 5011 section 2.1: the key tag of a revoked key is not the one it had */
}

/* The DS (digest 1, 2, 4) of a key as a CDS RDATA: key tag, algorithm, digest type, digest (RFC 4034 section 5.1, RFC 7344 section 3.1).  SHA-1 (RFC 9904: MUST NOT for a new DS) is made
 * here for one purpose: to find a SHA-1 CDS that an older run made, and take it out. */
static bool sm_cds_rdata(const zs_ctx_t *c, const zs_key_t *k, int dt, uint8_t *out, size_t *outlen) {
    uint8_t dg[64];
    size_t dl = 0;
    if (dt == 1) {
        EVP_MD_CTX *md = EVP_MD_CTX_new();
        unsigned int n = 0;
        bool ok = md && EVP_DigestInit_ex(md, EVP_sha1(), NULL) == 1 && EVP_DigestUpdate(md, c->apex, c->apex_len) == 1 && EVP_DigestUpdate(md, k->dnskey, k->dnskey_len) == 1 &&
                  EVP_DigestFinal_ex(md, dg, &n) == 1;
        EVP_MD_CTX_free(md);
        if (!ok) return false;
        dl = n;
    } else if (dns_dnssec_ds_digest(c->apex, c->apex_len, k->dnskey, k->dnskey_len, dt, dg, sizeof(dg), &dl) != 0) {
        return false;
    }
    out[0] = (uint8_t)(k->tag >> 8);
    out[1] = (uint8_t)k->tag;
    out[2] = k->alg;
    out[3] = (uint8_t)dt;
    memcpy(out + 4, dg, dl);
    *outlen = 4 + dl;
    return true;
}

typedef struct {
    uint8_t *rd;               /* (a CDNSKEY RDATA is as long as the DNSKEY: RSA, P-384, ML-DSA) */
    size_t len;
    bool dead;
} sm_rd_t;

typedef struct {
    sm_rd_t *v;
    size_t n, cap;
} sm_set_t;

static bool sm_set_has(const sm_set_t *s, const uint8_t *rd, size_t rl) {
    for (size_t i = 0; i < s->n; i++)
        if (!s->v[i].dead && s->v[i].len == rl && memcmp(s->v[i].rd, rd, rl) == 0) return true;
    return false;
}

static bool sm_set_add(zs_ctx_t *c, sm_set_t *s, const uint8_t *rd, size_t rl) {
    if (sm_set_has(s, rd, rl)) return true;
    if (s->n == s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 8;
        sm_rd_t *n = realloc(s->v, nc * sizeof(*n));
        if (!n) { emsg(c->err, c->errlen, "out of memory"); return false; }
        s->v = n;
        s->cap = nc;
    }
    s->v[s->n].rd = malloc(rl ? rl : 1);
    if (!s->v[s->n].rd) { emsg(c->err, c->errlen, "out of memory"); return false; }
    memcpy(s->v[s->n].rd, rd, rl);
    s->v[s->n].len = rl;
    s->v[s->n].dead = false;
    s->n++;
    return true;
}

static void sm_set_del(sm_set_t *s, const uint8_t *rd, size_t rl) {
    for (size_t i = 0; i < s->n; i++)
        if (!s->v[i].dead && s->v[i].len == rl && memcmp(s->v[i].rd, rd, rl) == 0) s->v[i].dead = true;
}

static void sm_set_free(sm_set_t *s) {
    for (size_t i = 0; i < s->n; i++) free(s->v[i].rd);
    free(s->v);
}

/* the RRs of the CDS or CDNSKEY RRset that came out of the sync update, as RRs of the zone */
static bool sm_final_set(zs_ctx_t *c, const sm_set_t *s, uint16_t type, uint32_t ttl, zone_canon_rr_t **out, size_t *nout) {
    size_t n = 0;
    for (size_t i = 0; i < s->n; i++) if (!s->v[i].dead) n++;
    *out = calloc(n ? n : 1, sizeof(**out));
    if (!*out) { emsg(c->err, c->errlen, "out of memory"); return false; }
    for (size_t i = 0; i < s->n; i++) {
        if (s->v[i].dead) continue;
        if (!zd_make_rr(&(*out)[*nout], c->apex, c->apex_len, type, ttl, s->v[i].rd, s->v[i].len)) { emsg(c->err, c->errlen, "out of memory"); return false; }
        (*nout)++;
    }
    return true;
}

/* dns_dnssec_syncupdate(): CDS and CDNSKEY RRs for the keys whose SyncPublish time has come (and SyncDelete not), taken out for the keys whose SyncDelete time has come, and for the digests and the CDNSKEY
 * that -G does not ask for.  The RRs of the input are what `exists` looks at (the diff is applied after the whole list was looked at). */
static bool sm_sync(zs_ctx_t *c, const sm_t *L, size_t nl, uint32_t keyttl) {
    const zs_params_t *p = c->p;
    sm_set_t cds = { 0 }, cdk = { 0 };
    bool ok = false;
    sm_set_t ocds = { 0 }, ocdk = { 0 };
    for (size_t i = 0; i < c->n_cds_in; i++) { size_t l; const uint8_t *r = zd_rr_rdata(&c->cds_in[i], &l); if (!sm_set_add(c, &ocds, r, l) || !sm_set_add(c, &cds, r, l)) goto out; }
    for (size_t i = 0; i < c->n_cdk_in; i++) { size_t l; const uint8_t *r = zd_rr_rdata(&c->cdk_in[i], &l); if (!sm_set_add(c, &ocdk, r, l) || !sm_set_add(c, &cdk, r, l)) goto out; }
    uint32_t cdsttl = c->n_cds_in ? c->cds_ttl : keyttl, cdkttl = c->n_cdk_in ? c->cdk_ttl : keyttl;
    for (size_t i = 0; i < nl; i++) {
        if (L[i].dead) continue;
        const zs_key_t *k = &L[i].k;
        bool sp = dns_dnssec_keymeta_syncpublish(&k->meta, p->now), sd = dns_dnssec_keymeta_syncdelete(&k->meta, p->now);
        if (sp) {
            for (int dt = 1; dt <= 4; dt++) {
                if (!(p->sync_digests & (1u << dt))) continue;
                uint8_t rd[4 + 64];
                size_t rl;
                if (!sm_cds_rdata(c, k, dt, rd, &rl)) continue;
                if (!sm_set_has(&ocds, rd, rl) && !sm_set_add(c, &cds, rd, rl)) goto out;
            }
            if (p->sync_cdnskey && !sm_set_has(&ocdk, k->dnskey, k->dnskey_len) && !sm_set_add(c, &cdk, k->dnskey, k->dnskey_len)) goto out;
        }
        if (ocds.n)
            for (int dt = 1; dt <= 4; dt++) {
                if (!(sd || !(p->sync_digests & (1u << dt)))) continue;
                uint8_t rd[4 + 64];
                size_t rl;
                if (!sm_cds_rdata(c, k, dt, rd, &rl)) continue;
                if (sm_set_has(&ocds, rd, rl)) sm_set_del(&cds, rd, rl);
            }
        if (ocdk.n && sm_set_has(&ocdk, k->dnskey, k->dnskey_len) && (sd || !p->sync_cdnskey)) sm_set_del(&cdk, k->dnskey, k->dnskey_len);
    }
    c->fin_cds_ttl = cdsttl;
    c->fin_cdk_ttl = cdkttl;
    ok = sm_final_set(c, &cds, 59, cdsttl, &c->fin_cds, &c->n_fin_cds) && sm_final_set(c, &cdk, 60, cdkttl, &c->fin_cdk, &c->n_fin_cdk);
out:
    sm_set_free(&cds);
    sm_set_free(&cdk);
    sm_set_free(&ocds);
    sm_set_free(&ocdk);
    return ok;
}

/* BIND 9.20 dnssec-signzone loadzonekeys() -> dns_dnssec_keylistfromrdataset(), over the DNSKEY RRset of the zone in BIND's order (canonical, RFC 4034 section 6.3), each RR once:
 *   - a key of an algorithm BIND implements is read (dns_dnssec_dnskey_bind_error()): one that BIND cannot read stops the run, whatever the mode and the keys named are
 *     ("failed to load the zone keys: out of range"); the keys of the other algorithms are skipped
 *   - load (no key argument, or -S: the first loadzonekeys() of main()): the private key of each zone key is looked for (keyload; the caller says "error reading ...: file not found" of one
 *     that is not there, as BIND does, in this order); c->own gets the keys found
 *   - c->zone_pub: BIND's key list has a key of the RRset (a public one at least: its "No signing keys specified or found." needs the list empty) */
static bool zone_keys(zs_ctx_t *c, bool load) {
    const size_t n = c->n_dk_in;
    const zone_canon_rr_t **o = dk_sorted(c);
    if (!o) { emsg(c->err, c->errlen, "out of memory"); return false; }
    bool ok = true;
    for (size_t i = 0; i < n && ok; i++) {
        if (i > 0 && dk_rdata_cmp(&o[i - 1], &o[i]) == 0) continue;
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(o[i], &rl);
        if (rl < 4) continue;                                          /* (BIND does not load such a zone) */
        const unsigned fl = (unsigned)rd[0] << 8 | rd[1];
        if (dns_dnssec_alg_bind_reads(rd[3])) {
            const char *e = dns_dnssec_dnskey_bind_error(rd, rl);
            if (e) { emsg(c->err, c->errlen, "failed to load the zone keys: %s", e); ok = false; continue; }
            if (zone_key_flags(fl)) c->zone_pub = true;
        }
        if (!load || rl < 5 || rl > DNSSEC_DNSKEY_RDATA_MAX || rd[2] != 3 || !zone_key_flags(fl)) continue;      /* (a longer RDATA is no key of an algorithm) */
        uint16_t tag = dns_dnssec_key_tag(rd, rl);
        bool seen = false;
        for (size_t j = 0; j < c->nown; j++) if (in_list_as(c->p, &c->own[j], rd[3], tag, rd, rl)) seen = true;
        if (seen) continue;
        if (c->nown >= ZS_MAX_KEYS) {
            if (c->p->smart) { emsg(c->err, c->errlen, "more than %d keys in the DNSKEY RRset have a private key", ZS_MAX_KEYS); ok = false; }
            continue;
        }
        if (c->p->keyload(c->p->keyload_ud, rd[3], tag, rd, rl, &c->own[c->nown])) c->nown++;
        if (c->p->keyload_error && *c->p->keyload_error) { emsg(c->err, c->errlen, "failed to load the zone keys: %s", *c->p->keyload_error); ok = false; }
    }
    free(o);
    return ok;
}

/* The keys of the DNSKEY RRset that have no private key are in BIND's list too (dns_dnssec_keylistfromrdataset(): the public key): a key file that is the same key with the REVOKE flag
 * takes their DNSKEY RR out, a Delete time of their key file does, and syncupdate() takes their CDS and CDNSKEY out as it does for the others.  One key of an algorithm and key tag:
 * one with a private key is preferred, else the first of the RRset (addkey()).  They never sign, and are not in the list the rest of the signer works with. */
static bool sm_add_public(zs_ctx_t *c, sm_t *L, size_t *n) {
    const zs_params_t *p = c->p;
    const zone_canon_rr_t **o = dk_sorted(c);
    if (!o) { emsg(c->err, c->errlen, "out of memory"); return false; }
    for (size_t i = 0; i < c->n_dk_in; i++) {
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(o[i], &rl);
        if (rl < 5 || rl > DNSSEC_DNSKEY_RDATA_MAX || rd[2] != 3 || !zone_key_flags((unsigned)rd[0] << 8 | rd[1])) continue;
        if (!dns_dnssec_alg_bind_reads(rd[3]) && !dns_dnssec_alg_can_sign(rd[3])) continue;
        const uint16_t tag = dns_dnssec_key_tag(rd, rl);
        size_t j;
        for (j = 0; j < *n; j++) if (in_list_as(p, &L[j].k, rd[3], tag, rd, rl)) break;
        if (j < *n) continue;
        sm_t *s = &L[(*n)++];
        s->src = SM_ZONE_PUB;
        memcpy(s->k.dnskey, rd, rl);
        s->k.dnskey_len = rl;
        s->k.alg = rd[3];
        s->k.flags = (uint16_t)((unsigned)rd[0] << 8 | rd[1]);
        s->k.tag = tag;
    }
    free(o);
    return true;
}

/* The key list of smart signing, as BIND 9.20 dnssec-signzone main() and build_final_keylist() make it:
 *   1. the keys of the DNSKEY RRset of the zone that have a private key (loadzonekeys(): the key files of the key directory), then the keys named (loadexplicitkeys(): forced to publish and to sign),
 *   2. the key files of the key directory: a key that is not in the list is added to it (and to the DNSKEY RRset when its metadata say publish), a key that is in it takes the metadata of the file:
 *      Delete takes it out of the DNSKEY RRset, a new Revoke time revokes it (the DNSKEY RR is replaced by one with the REVOKE flag), Publish / Activate decide what it does.
 * The keys of the DNSKEY RRset that have no private key are in it too (sm_add_public()). */
static bool smart_keys(zs_ctx_t *c) {
    const zs_params_t *p = c->p;
    uint32_t keyttl = p->dnskey_ttl_set ? p->dnskey_ttl : c->soa_ttl;
    if (p->maxttl_set && p->dnskey_ttl_set && keyttl > p->maxttl) { warnf(c, "Specified key TTL %u exceeds maxttl %u: using the maxttl", (unsigned)keyttl, (unsigned)p->maxttl); keyttl = p->maxttl; }
    if (c->dnskey_ttl_set) {
        if (p->dnskey_ttl_set && keyttl != c->dnskey_ttl) {
            warnf(c, "User-specified TTL %u conflicts with existing DNSKEY RRset TTL.", (unsigned)keyttl);
            warnf(c, "Imported keys will use the RRSet TTL %u instead.", (unsigned)c->dnskey_ttl);
        }
        keyttl = c->dnskey_ttl;
    }
    size_t cap = c->n_dk_in + p->nkeys + p->nrepo + 1, n = 0;
    sm_t *L = calloc(cap, sizeof(*L));
    c->kcopy = calloc(cap, sizeof(*c->kcopy));
    c->kpub = calloc(cap, sizeof(*c->kpub));
    if (!L || !c->kcopy || !c->kpub) { free(L); emsg(c->err, c->errlen, "out of memory"); return false; }
    bool ok = false;

    for (size_t i = 0; i < c->nown; i++) {                             /* the keys of the DNSKEY RRset that have a private key (zone_keys()) */
        L[n].k = c->own[i];
        L[n].src = SM_ZONE;
        if (c->own[i].meta.major == 1 && c->own[i].meta.minor <= 2) L[n].force_pub = L[n].force_sign = true;     /* a key file of before smart signing: always published and signing */
        n++;
    }
    if (!sm_add_public(c, L, &n)) goto out;
    for (size_t i = 0; i < p->nkeys; i++) {
        const zs_key_t *e = &p->keys[i];
        size_t j;
        for (j = 0; j < n; j++) if (in_list_as(p, &L[j].k, e->alg, e->tag, e->dnskey, e->dnskey_len)) break;
        zs_key_t nk = *e;
        if (j == n) { L[n].src = SM_USER; n++; }
        else {
            zs_key_replace(&nk, &L[j].k);
            if (L[j].src == SM_ZONE_PUB) L[j].src = SM_ZONE;            /* (BIND: key->key = newkey, the key of the zone now has its private key) */
        }
        L[j].k = nk;
        L[j].force_pub = L[j].force_sign = true;
    }

    /* the key files of the key directory, with what their metadata say now */
    sm_t *R = calloc(p->nrepo ? p->nrepo : 1, sizeof(*R));
    if (!R) { emsg(c->err, c->errlen, "out of memory"); goto out; }
    size_t nr = 0;
    uint32_t shortest = 0;
    for (size_t i = 0; i < p->nrepo; i++) {
        if (p->repo[i].meta.major == 1 && p->repo[i].meta.minor <= 2) continue;       /* a key file of before smart signing is not looked for in the key directory (BIND findmatchingkeys()) */
        sm_t *r = &R[nr++];
        r->k = p->repo[i];
        r->src = SM_REPO;
        dns_dnssec_hints_t h;
        dns_dnssec_keymeta_hints(&r->k.meta, p->now, &h);
        r->hint_pub = h.publish; r->hint_sign = h.sign; r->hint_remove = h.remove; r->prepublish = h.prepublish;
        if (h.revoke_flag && !(r->k.flags & ZD_KEYFLAG_REVOKE)) sm_set_flags(&r->k, (uint16_t)(r->k.flags | ZD_KEYFLAG_REVOKE));
        if (r->k.ttl && (shortest == 0 || r->k.ttl < shortest)) shortest = r->k.ttl;
    }

    /* updatekeys() */
    uint32_t ttl = keyttl;
    bool found_ttl = false;
    for (size_t i = 0; i < n; i++) {
        if (L[i].src == SM_USER && (L[i].hint_pub || L[i].force_pub) && !sm_publish(c, &L[i], ttl)) goto out2;
        if (L[i].src == SM_ZONE || L[i].src == SM_ZONE_PUB) { ttl = c->dnskey_ttl_set ? c->dnskey_ttl : ttl; found_ttl = true; }
    }
    if (!found_ttl && nr && shortest) ttl = shortest;
    for (size_t i = 0; i < nr; i++) {
        sm_t *k1 = &R[i];
        size_t j;
        for (j = 0; j < n; j++) if (!L[j].dead && sm_same_key(&k1->k, &L[j].k)) break;
        if (j == n) {                                                  /* not in the list: it joins it, and the DNSKEY RRset when it is to be published */
            L[n] = *k1;
            sm_t *s = &L[n++];
            if (s->hint_pub || s->force_pub) { if (!sm_publish(c, s, ttl)) goto out2; }
            continue;
        }
        sm_t *k2 = &L[j];
        bool key_revoked = ((k1->k.flags ^ k2->k.flags) & ZD_KEYFLAG_REVOKE) != 0;
        k2->k.meta = k1->k.meta;                                      /* dst_key_copy_metadata() */
        if (k1->hint_remove) {
            sm_remove(c, k2, "expired");
            k2->dead = true;
        } else if (key_revoked && (k1->k.flags & ZD_KEYFLAG_REVOKE)) {
            sm_remove(c, k2, "revoked");
            k2->dead = true;
            L[n] = *k1;
            sm_t *s = &L[n++];
            if (!sm_publish(c, s, ttl)) goto out2;
            s->k.ksk_forced = true;                                    /* a revoked key is treated as a key-signing key, whatever it was */
        } else {
            k2->hint_sign = k1->hint_sign;
            k2->hint_pub = k1->hint_pub;
            if (k2->src == SM_ZONE_PUB) {
                k2->k.elsewhere = k1->k.elsewhere;
                k2->k.pub = k1->k.pub;
            }
        }
    }

    /* the list the rest of the signer works with */
    size_t m = 0;
    for (size_t i = 0; i < n; i++) {
        if (L[i].dead) continue;
        if (L[i].src == SM_ZONE_PUB && !(L[i].k.elsewhere && L[i].hint_sign)) {     /* (a key with no private key: its DNSKEY RR stays in the zone, as the rest of the signer knows) */
            if (L[i].hint_pub) c->kpub[c->n_kpub++] = L[i].k;           /* (BIND ispublishedkey(): -R does not drop its signatures) */
            continue;
        }
        zs_key_t *k = &c->kcopy[m++];
        *k = L[i].k;
        k->active = (L[i].force_sign || L[i].hint_sign) && (k->pkey || k->elsewhere);      /* (a key file of dnssec-importkey has no private key: BIND takes it for one that signs, and fails when it has to) */
        k->published = L[i].force_pub || L[i].hint_pub;                  /* (BIND ispublishedkey() also says !hint_remove: a key with hint_remove has no hint_publish, and only a key of the repository has it) */
        k->inactive = !dns_dnssec_keymeta_active(&k->meta, p->now);
    }
    c->keys = c->kcopy;
    c->nkeys = m;
    {
        size_t w = 0;
        for (size_t i = 0; i < n; i++) if (!L[i].dead) { if (w != i) L[w] = L[i]; w++; }
        ok = sm_sync(c, L, w, keyttl);
    }
out2:
    free(R);
out:
    free(L);
    return ok;
}

static bool setup_keys(zs_ctx_t *c) {
    const zs_params_t *p = c->p;
    if (p->nkeys > ZS_MAX_KEYS) { emsg(c->err, c->errlen, "no keys, or more than %d", ZS_MAX_KEYS); return false; }
    c->keys = p->keys;
    c->nkeys = p->nkeys;
    /* BIND main(): the keys of the DNSKEY RRset are read before anything is done with them, with their private keys when no key is an argument or with -S (loadzonekeys()), else
     * after the keys named (loadexplicitkeys(), which the caller has read); a key named that could not be read is fatal there */
    const bool zfirst = p->smart || p->zone_keys_first || (p->nkeys == 0 && !p->key_error);
    if (p->key_error && !zfirst) { emsg(c->err, c->errlen, "%s", p->key_error); return false; }
    c->zone_loaded = p->keyload && zfirst;
    if (!zone_keys(c, c->zone_loaded)) return false;
    if (p->key_error) { emsg(c->err, c->errlen, "%s", p->key_error); return false; }
    if (p->smart) {
        if (!find_apex_soa(c)) { emsg(c->err, c->errlen, "the SOA record is not complete"); return false; }
        if (!smart_keys(c)) return false;
    } else if (zfirst && p->keyload && p->nkeys == 0) {
        c->keys = c->own;                                              /* no keys named: the keys of the DNSKEY RRset of the zone that have a private key */
        c->nkeys = c->nown;
    } else if (zfirst && p->keyload) {
        /* the keys of the DNSKEY RRset of the zone that have a private key, in their order, then the keys named (-k only): a key named that is one of them replaces it (BIND
         * loadexplicitkeys(): key->key = newkey, forced to publish and to sign, a key-signing key with -k) */
        c->kcopy = calloc(c->nown + p->nkeys + 1, sizeof(*c->kcopy));
        if (!c->kcopy) { emsg(c->err, c->errlen, "out of memory"); return false; }
        size_t m = 0;
        for (size_t i = 0; i < c->nown; i++) c->kcopy[m++] = c->own[i];
        for (size_t i = 0; i < p->nkeys; i++) {
            size_t j;
            for (j = 0; j < m; j++) if (in_list_as(p, &c->kcopy[j], p->keys[i].alg, p->keys[i].tag, p->keys[i].dnskey, p->keys[i].dnskey_len)) break;
            zs_key_t nk = p->keys[i];
            if (j == m) m++;
            else zs_key_replace(&nk, &c->kcopy[j]);
            c->kcopy[j] = nk;
        }
        c->keys = c->kcopy;
        c->nkeys = m;
    }
    /* BIND's key list has the keys of the DNSKEY RRset that have no private key too: with one of them, no key signs and the check after the signing says what is not signed */
    c->nokeys = c->nkeys == 0 && !c->zone_pub;
    if (c->nokeys) {
        if (!p->no_check) { emsg(c->err, c->errlen, "No signing keys specified or found."); return false; }
        warnf(c, "No keys specified or found");
    }
    c->sign_norm = calloc(c->nkeys + 1, sizeof(*c->sign_norm));
    c->sign_dk = calloc(c->nkeys + 1, sizeof(*c->sign_dk));
    c->sign_cds = calloc(c->nkeys + 1, sizeof(*c->sign_cds));
    if (!c->sign_norm || !c->sign_dk || !c->sign_cds) { emsg(c->err, c->errlen, "out of memory"); return false; }
    bool nonksk_in_zone = false;
    for (size_t i = 0; i < c->nkeys; i++) {
        const zs_key_t *k = &c->keys[i];
        for (size_t j = i + 1; j < c->nkeys && !p->smart; j++)
            if (same_rdata(c->keys[j].dnskey, c->keys[j].dnskey_len, k->dnskey, k->dnskey_len)) {      /* (two keys may have the same key tag; a key given twice would sign twice) */
                emsg(c->err, c->errlen, "the key of algorithm %u with the key tag %u is given twice", k->alg, k->tag);
                return false;
            }
        if (p->smart && !(k->flags & ZD_KEYFLAG_REVOKE) && key_is_ksk(k)) c->ksk_of_alg[k->alg] = true;         /* BIND have_ksk: every key of the list, published or not */
        if (!k->published && !(p->smart && k->active)) continue;
        if (!dns_dnssec_alg_can_sign(k->alg)) { emsg(c->err, c->errlen, "algorithm %u cannot be used for signing", k->alg); return false; }
        if (p->add_keys && !(k->flags & ZD_KEYFLAG_SEP)) nonksk_in_zone = true;
        if (k->published && !(k->flags & ZD_KEYFLAG_REVOKE) && key_is_ksk(k)) c->ksk_of_alg[k->alg] = true;
    }
    /* the DNSKEY RRset of the zone: BIND signs the one the input has (the keys named are not added to it) */
    if (c->n_dk_in == 0 && !(p->add_keys && c->nkeys)) { emsg(c->err, c->errlen, "failed to find keys at the zone apex: not found"); return false; }
    const zone_canon_rr_t **o = dk_sorted(c);
    if (!o) { emsg(c->err, c->errlen, "out of memory"); return false; }
    for (size_t i = 0; i < c->n_dk_in; i++) {
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(o[i], &rl);
        if (rl < 5) continue;
        unsigned fl = (unsigned)rd[0] << 8 | rd[1];
        if (!(fl & ZD_KEYFLAG_SEP)) nonksk_in_zone = true;
        if (!((fl & ZD_KEYFLAG_ZONE) && !(fl & ZD_KEYFLAG_REVOKE) && (fl & ZD_KEYFLAG_SEP)) || c->ksk_of_alg[rd[3]]) continue;
        /* a key-signing key of the RRset counts when it is in the key list: not when another key with its key tag has its place there (in_list_as()), nor when it has taken the place of a zone-signing key itself */
        const uint16_t tag = dns_dnssec_key_tag(rd, rl);
        bool taken = false;
        for (size_t j = 0; j < c->nkeys && !taken; j++)
            taken = (c->keys[j].published || p->smart) && in_list_as(p, &c->keys[j], rd[3], tag, rd, rl) && (!same_rdata(c->keys[j].dnskey, c->keys[j].dnskey_len, rd, rl) || !key_is_ksk(&c->keys[j]));
        for (size_t j = 0; j < i && !taken && !p->keys_distinct; j++) {
            size_t l;
            const uint8_t *r = zd_rr_rdata(o[j], &l);
            taken = l >= 5 && r[3] == rd[3] && zone_key_flags((unsigned)r[0] << 8 | r[1]) && !same_rdata(r, l, rd, rl) && dns_dnssec_key_tag(r, l) == tag;
        }
        if (!taken) c->ksk_of_alg[rd[3]] = true;
    }
    free(o);
    /* BIND 9.20 dnssec-signzone warnifallksk(): the DNSKEY RRset has a key without the SEP flag, or -z says the flag is to be ignored (-k plays no part here) */
    if (!nonksk_in_zone && p->mode != ZS_MODE_CSK) {
        if (!p->no_check) { emsg(c->err, c->errlen, "No non-KSK DNSKEY found; supply a ZSK or use '-z'."); return false; }
        warnf(c, "No non-KSK DNSKEY found; supply a ZSK or use '-z'.");
    }
    /* BIND 9.20 dnssec-signzone main() after warnifallksk(), with an NSEC3 chain to make: dns_nsec_nseconly() (a DNSKEY of RSAMD5, DSA or RSASHA1, which have no NSEC3 form: RFC 5155
     * section 2), then the iterations (-H, or the NSEC3PARAM of the zone) */
    if (c->pc.nsec3) {
        for (size_t i = 0; i < c->n_dk_in; i++) {
            size_t rl;
            const uint8_t *rd = zd_rr_rdata(&c->dk_in[i], &rl);
            if (rl >= 4 && (rd[3] == 1 || rd[3] == 3 || rd[3] == DNSSEC_ALG_RSASHA1)) { emsg(c->err, c->errlen, "NSEC3 generation requested with NSEC-only DNSKEY"); return false; }
        }
        if (c->pc.iterations > ZS_NSEC3_MAX_ITERATIONS) { emsg(c->err, c->errlen, "NSEC3 iterations too big.  Maximum iterations allowed %d.", ZS_NSEC3_MAX_ITERATIONS); return false; }
    }
    /* BIND 9.20 dnssec-signzone signset(): which of the signing keys signs what.  iszsk(): -z, or no key-signing key; isksk(): the SEP flag or -k.  A revoked key signs the DNSKEY RRset only (RFC 5011
     * section 2.1).  The DNSKEY, CDS and CDNSKEY RRsets of the apex: a key signs when it is a key-signing key, or when no key-signing key of its algorithm (not revoked; named, or in the DNSKEY RRset) exists,
     * or when it is a zone-signing key and -x is not set. */
    for (size_t i = 0; i < c->nkeys; i++) {
        const zs_key_t *k = &c->keys[i];
        if (!k->active) continue;
        if (!k->pkey && !k->elsewhere) { emsg(c->err, c->errlen, "the active key %u has no private key", k->tag); return false; }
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
        if (nm->kind == ZD_DELEG && !zone_cut_holds(t)) continue;           /* the delegation NS and what the parent has: DS, the Delegation Types (RFC 4034 section 4.1.2) */
        types[n++] = t;
    }
    bool signed_rrset = nm->kind == ZD_AUTH || nm->has_signed;
    if (nm->apex) {
        types[n++] = 48;                                               /* DNSKEY */
        if (c->p->nsec3) types[n++] = 51;                              /* NSEC3PARAM */
        if (c->p->zonemd) types[n++] = 63;                             /* ZONEMD */
        if (c->n_fin_cds) types[n++] = 59;                             /* smart signing: the CDS and CDNSKEY RRs the engine makes */
        if (c->n_fin_cdk) types[n++] = 60;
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
        if (nm->kind == ZD_DELEG && zone_cut_signs(t)) j->flags |= JF_SIGN;   /* RFC 4035 section 2.2: the parent signs DS (and the Delegation Types, delext-14 section 6), never the delegation NS */
        k = e;
    }
    return true;
}

/* BIND lib/dns/masterdump.c dump_order(): the SOA RRset first, the NS RRset next, the others by type (the RRSIG RRs follow the RRset they sign) */
static int dump_key(uint16_t type) { return type == 6 ? 0 : type == 2 ? 1 : (int)type + 2; }

/* the jobs of one name from `from` on, in the order of the output (a name has few RRsets: insertion sort) */
static void sort_jobs_by_type(zs_ctx_t *c, size_t from) {
    for (size_t i = from + 1; i < c->njobs; i++) {
        zs_job_t v = c->jobs[i];
        size_t j = i;
        while (j > from && dump_key(c->jobs[j - 1].type) > dump_key(v.type)) { c->jobs[j] = c->jobs[j - 1]; j--; }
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
    zone_canon_free(c->cds_in, c->n_cds_in);
    zone_canon_free(c->cdk_in, c->n_cdk_in);
    free(c->kpub);
    zone_canon_free(c->fin_cds, c->n_fin_cds);
    zone_canon_free(c->fin_cdk, c->n_fin_cdk);
    free(c->kcopy);
    free(c->sign_norm);
    free(c->sign_dk);
    free(c->sign_cds);
    free(c->kn);
    for (size_t i = 0; i < c->nkn_pub; i++) EVP_PKEY_free(c->kn_pub[i]);
    free(c->kn_pub);
    for (size_t i = 0; i < c->nown; i++) zs_key_clear(&c->own[i]);
    zd_zone_free(&c->z);
    free(c->name_rec);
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
    /* the apex as it is written in the output for the owners: the case the caller gave it */
    uint8_t ow[256];
    long ol = write_uncompressed_name_ext(ow, 0, sizeof(ow), c->domain, false);
    if (ol < 0 || zd_name_text(ow, (size_t)ol, c->domain_abs, sizeof(c->domain_abs)) == 0) {
        emsg(c->err, c->errlen, "the zone name cannot be written");
        return false;
    }
    c->domain = c->domain_abs;
    if (dns_name_normalize(c->domain, c->apex_rec, sizeof(c->apex_rec)) == (size_t)-1) { emsg(c->err, c->errlen, "the zone name is not a domain name"); return false; }
    return true;
}

/* the keys that the RRSIGs of the input may name, as BIND's key list has them: the keys that sign, the keys of the DNSKEY RRset (public keys, if no private key was found for them), and the
 * key files of the key directory for the other keys that signatures name */
static void kn_many(zs_ctx_t *c, unsigned same, uint8_t alg, uint16_t tag) {
    if (same == ZD_SAME_TAG_MAX)
        warnf(c, "more than %d keys have the algorithm %u and the key tag %u: only the first %d are tried for a signature of the zone, the signatures of the others are not kept", ZD_SAME_TAG_MAX, alg, tag, ZD_SAME_TAG_MAX);
}

static bool build_kn(zs_ctx_t *c) {
    size_t cap = c->nkeys + c->n_dk_in + c->ncand + 1;
    c->kn = calloc(cap, sizeof(*c->kn));
    c->kn_pub = calloc(cap, sizeof(*c->kn_pub));
    if (!c->kn || !c->kn_pub) { emsg(c->err, c->errlen, "out of memory"); return false; }
    for (size_t i = 0; i < c->nkeys; i++) {
        const zs_key_t *k = &c->keys[i];
        unsigned same = 0;
        for (size_t q = 0; q < i; q++) if (c->kn[q].alg == k->alg && c->kn[q].tag == k->tag) same++;
        kn_many(c, same, k->alg, k->tag);
        zs_kn_t *n = &c->kn[c->nkn++];
        n->alg = k->alg; n->tag = k->tag; n->flags = k->flags; n->pub = k->pub; n->nth = same;
        n->signing = k->active; n->published = k->published; n->pubonly = !k->pkey;
        n->zone_key = (k->flags & ZD_KEYFLAG_ZONE) != 0; n->active_now = !k->inactive; n->rd = k->dnskey; n->rl = k->dnskey_len;
    }
    for (size_t i = 0; i < c->n_dk_in; i++) {
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(&c->dk_in[i], &rl);
        if (rl < 5 || rd[2] != 3) continue;
        const uint16_t tag = dns_dnssec_key_tag(rd, rl);
        bool known = false;                                      /* the key itself, not another one with its key tag */
        unsigned same = 0;
        for (const zs_kn_t *q = kn_find(c, 0, rd[3], tag); q && !known; q = kn_find(c, (size_t)(q - c->kn) + 1, rd[3], tag), same++) known = same_rdata(q->rd, q->rl, rd, rl);
        if (known) continue;
        char em[160];
        EVP_PKEY *pub = dns_dnssec_pubkey_from_dnskey(rd, rl, em, sizeof(em));
        if (!pub) continue;                                      /* a key that is not a key: the signatures that name it are orphans */
        c->kn_pub[c->nkn_pub++] = pub;
        kn_many(c, same, rd[3], tag);
        zs_kn_t *n = &c->kn[c->nkn++];
        n->alg = rd[3]; n->tag = tag; n->flags = (uint16_t)((unsigned)rd[0] << 8 | rd[1]); n->pub = pub; n->rd = rd; n->rl = rl; n->nth = same;
        n->published = !c->p->smart; n->pubonly = true; n->zone_key = (n->flags & ZD_KEYFLAG_ZONE) != 0;
        for (size_t q = 0; q < c->n_kpub && !n->published; q++) n->published = same_rdata(c->kpub[q].dnskey, c->kpub[q].dnskey_len, rd, rl);
        /* a key that BIND has from the DNSKEY RRset alone has no timing metadata and is not active (dns_dnssec_keyactive(): -Q drops its signatures); with no key named, its key file was
         * read (loadzonekeys()): the metadata are those of the file */
        n->active_now = false;
        if (c->zone_loaded && c->p->keyfind) {
            uint8_t kr[DNSSEC_DNSKEY_RDATA_MAX];
            size_t krl = sizeof(kr);
            bool priv = false, away = false, act = false;
            if (c->p->keyfind(c->p->keyfind_ud, n->alg, n->tag, kr, &krl, &priv, &away, &act) && same_rdata(kr, krl, rd, rl)) {
                n->active_now = act;
                n->nofile = away;
            } else {
                n->nofile = true;
            }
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
            if (!zd_rrsig_parse(rd, rl, &h) || (have_last && h.alg == last_alg && h.tag == last_tag) || kn_find(c, 0, h.alg, h.tag)) continue;
            last_alg = h.alg; last_tag = h.tag; have_last = true;       /* (the candidates are sorted by owner: the same key twice in a row is looked for once) */
            uint8_t kr[DNSSEC_DNSKEY_RDATA_MAX];
            size_t krl = sizeof(kr);
            bool priv = false, away = false, act = true;
            if (!c->p->keyfind(c->p->keyfind_ud, h.alg, h.tag, kr, &krl, &priv, &away, &act) || krl < 5 || kr[2] != 3 || kr[3] != h.alg) continue;
            char em[160];
            EVP_PKEY *pub = dns_dnssec_pubkey_from_dnskey(kr, krl, em, sizeof(em));
            if (!pub) continue;
            c->kn_pub[c->nkn_pub++] = pub;
            zs_kn_t *n = &c->kn[c->nkn++];
            n->alg = h.alg; n->tag = h.tag; n->flags = (uint16_t)((unsigned)kr[0] << 8 | kr[1]); n->pub = pub;
            n->published = false; n->pubonly = !priv; n->zone_key = (n->flags & ZD_KEYFLAG_ZONE) != 0; n->active_now = act;
        }
    }
    for (size_t i = 0; i < c->nkn; i++)
        for (size_t q = 0; q < c->nkeys; q++)
            if (c->kn[q].signing && c->kn[q].alg == c->kn[i].alg && c->kn[q].tag == c->kn[i].tag && c->kn[i].nsign++ == 0) c->kn[i].sign1 = q;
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
    if (!prepare_names(c) || !collect(c, &c->z) || !name_recs(c) || !resolve_chain(c) || !setup_keys(c)) goto out;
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
    size_t cds_first = c->ngen, cdk_first = 0;
    for (size_t i = 0; i < c->n_fin_cds; i++) {
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(&c->fin_cds[i], &rl);
        if (!gen_add(c, c->apex, c->apex_len, 59, c->fin_cds_ttl, rd, rl, NULL)) { free(bm); emsg(err, errlen, "out of memory"); goto out; }
    }
    qsort(c->gen + cds_first, c->n_fin_cds, sizeof(*c->gen), rr_cmp_sorted);
    cdk_first = c->ngen;
    for (size_t i = 0; i < c->n_fin_cdk; i++) {
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(&c->fin_cdk[i], &rl);
        if (!gen_add(c, c->apex, c->apex_len, 60, c->fin_cdk_ttl, rd, rl, NULL)) { free(bm); emsg(err, errlen, "out of memory"); goto out; }
    }
    qsort(c->gen + cdk_first, c->n_fin_cdk, sizeof(*c->gen), rr_cmp_sorted);
    size_t n3p_idx = 0, nsec_first = 0, n3_first = 0;
    if (p->nsec3) {
        uint8_t rd[5 + 255];
        rd[0] = 1;
        rd[1] = 0;                              /* flags 0: RFC 5155 section 4.1.2 */
        wr16(rd + 2, p->iterations);
        rd[4] = p->salt_len;
        memcpy(rd + 5, p->salt, p->salt_len);
        /* the owner of an NSEC3 RR is the 32-character hash label and the apex: 1 + 32 + the apex must fit the 255 octets of a name (RFC 1035 section 2.3.4); BIND 9.20.30: fatal at the first
         * hash of a zone whose apex is longer than 222 octets (dns_nsec3_hashname(): ran out of space) */
        if (c->apex_len > 255 - 33) { free(bm); emsg(err, errlen, "addnsec3: dns_nsec3_hashname(): ran out of space"); goto out; }
        n3p_idx = c->ngen;
        if (!gen_add(c, c->apex, c->apex_len, 51, 0, rd, 5 + (size_t)p->salt_len, NULL)) { free(bm); emsg(err, errlen, "out of memory"); goto out; }   /* TTL 0: BIND 9.20 (G1-D10) */
        if (!zd_nsec3_set(&c->z, p->optout, p->salt, p->salt_len, p->iterations, &n3, &nn3, err, errlen)) { free(bm); goto out; }
        n3_first = c->ngen;
        for (size_t i = 0; i < nn3; i++) {
            uint8_t rdn[5 + 255 + 1 + 20 + ZD_BITMAP_MAX];
            size_t w = 0;
            rdn[w++] = 1;
            rdn[w++] = c->n3_flags;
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
            uint8_t rdn[256 + ZD_BITMAP_MAX];
            const dns_record_t *nxr = c->name_rec[idx[(q + 1) % cnt]];
            long nl = write_uncompressed_name_ext(rdn, 0, 256, nxr->name, false);    /* RFC 6840 section 5.1: the next name keeps its case */
            if (nl < 0) { free(idx); free(bm); emsg(err, errlen, "%s: the name cannot be written", nxr->name); goto out; }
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
                if (c->n_fin_cds) {
                    zs_job_t *jc = add_gen_job(c, (uint32_t)ni, &c->gen[cds_first], (uint32_t)c->n_fin_cds, 59, c->fin_cds_ttl, apex_labels);
                    if (!jc) { emsg(err, errlen, "out of memory"); goto out; }
                    jc->flags |= JF_DNSKEY;
                }
                if (c->n_fin_cdk) {
                    zs_job_t *jc = add_gen_job(c, (uint32_t)ni, &c->gen[cdk_first], (uint32_t)c->n_fin_cdk, 60, c->fin_cdk_ttl, apex_labels);
                    if (!jc) { emsg(err, errlen, "out of memory"); goto out; }
                    jc->flags |= JF_DNSKEY;
                }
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
