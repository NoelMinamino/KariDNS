#ifndef DNS_ZONE_SIGN_H
#define DNS_ZONE_SIGN_H

/*
 * dns_zone_sign.h - the zone signing engine of karidns-signzone (rank 2, ordinary process code: it mallocs and may start threads).
 *
 * A parsed zone (zone_arena_t, what dns_zone_parser.c makes of zone file text) and the keys go in, the signed zone comes out record by
 * record through a sink: the RRs of the input (renderable by the caller, which owns zone text writing) and the lines of the records the
 * signer makes (RRSIG, NSEC / NSEC3 / NSEC3PARAM, DNSKEY, ZONEMD).  The engine is the part of BIND's dnssec-signzone that the KariDNS
 * signer uses (docs/karidns-signzone.md), following RFC 4034 / 4035 / 5155 / 6840 / 9276 and where those leave room, BIND 9.20.30
 * measured with the same input (G1-D10, docs/karidns-signzone.md "BIND 9.20 parity"):
 *
 *   - the input's DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM RRs are not copied; the DNSKEY RRset is made from the keys; the chain is made again
 *     (NSEC, or NSEC3 with optional opt-out) and so are the signatures, except the RRSIGs of the input that verify (RFC 4034 section 3.1.8.1
 *     over the RRset as it is now) and are not due: a forged or stale RRSIG of the input is dropped, never published
 *   - every authoritative RRset is signed with every algorithm of the DNSKEY RRset (RFC 4035 section 2.2, RFC 6840 section 5.11); delegation
 *     NS RRsets, glue and names below a delegation or a DNAME are not signed
 *   - the SOA serial: keep, increment (RFC 1982), unixtime or date (BIND's -N)
 *   - optionally a ZONEMD (RFC 8976, SIMPLE, SHA-384 or SHA-512), made over the signed zone
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>

#include "dns_dnssec_key.h"
#include "dns_zone_parser.h"

#define ZS_MAX_KEYS 64
/* BIND 9.20 dnssec-signzone refuses -H above 50 ("NSEC3 iterations too big", measured); RFC 9276 section 3.1 says 0 */
#define ZS_NSEC3_MAX_ITERATIONS 50

enum { ZS_PLACE_NONE = 0, ZS_PLACE_KSK, ZS_PLACE_ZSK };

typedef struct {
    EVP_PKEY *pkey;            /* the private key (not owned); NULL: a published key without a private part */
    EVP_PKEY *pub;             /* the public key made from dnskey (owned: zs_key_clear()) */
    uint8_t alg;
    uint16_t flags;            /* DNSKEY flags: 256 ZSK, 257 KSK / CSK */
    uint16_t tag;
    bool active;               /* signs */
    bool inactive;             /* its timing metadata say it is no longer active (BIND dns_dnssec_keyactive() false): -Q drops its signatures */
    bool elsewhere;            /* no pkey here, the key is kept elsewhere ("External:"): smart signing takes it for a signing key as its timing metadata say, as BIND does, and a signature it
                                * would have to make stops the run */
    bool ksk_forced;           /* named with -k: a key-signing key whatever its flags say (BIND) */
    uint8_t place;             /* ZS_PLACE_*: the role of the key whose place in the key list it took (zs_key_replace()): it counts instead of the SEP flag */
    bool published;            /* in the DNSKEY RRset (an active key is published too) */
    uint8_t dnskey[DNSSEC_DNSKEY_RDATA_MAX];
    size_t dnskey_len;
    dns_dnssec_keymeta_t meta;  /* the timing metadata of the key file (meta.major 0: none, a key made from its DNSKEY RR alone); smart signing (-S) reads them */
    uint32_t ttl;              /* the TTL of the DNSKEY RR in the key's .key file (0: none) */
} zs_key_t;

/* Fills k: from priv (dnskey RDATA, tag, public key) or, with priv NULL, from the DNSKEY RDATA given (a published key without private part).
 * An active key needs priv.  false with a message. */
bool zs_key_init(zs_key_t *k, EVP_PKEY *priv, uint8_t alg, uint16_t flags, const uint8_t *dnskey, size_t dnskey_len, bool active, bool published,
                 char *err, size_t errlen);
void zs_key_clear(zs_key_t *k);
/* BIND 9.20 dnssec-signzone loadexplicitkeys(): a key named that has the algorithm and the key tag of a key of the key list takes its place there: the key is the new one, whether it is a
 * key-signing key stays what the place had.  -k is another thing: it makes any place a key-signing one, and a key that is named without it hands on no role of its own (a key that took the
 * place of a key named before it, and then that of a key of the zone, has the role of the key of the zone).  Sets the role of nk; the caller puts it in the place of old. */
void zs_key_replace(zs_key_t *nk, const zs_key_t *old);

/* BIND 9.20 dnssec-signzone: DEFAULT: the zone-signing keys sign every RRset and the key-signing keys sign the DNSKEY, CDS and CDNSKEY RRsets as well (a key-signing key is a key with the SEP flag or one named with -k); SPLIT (-x): the DNSKEY / CDS / CDNSKEY RRsets are signed by the
 * key-signing keys only (by a zone-signing key when no key-signing key of the algorithm exists); CSK (-z): the SEP flag is ignored, every key signs every RRset */
typedef enum { ZS_MODE_DEFAULT = 0, ZS_MODE_SPLIT, ZS_MODE_CSK } zs_mode_t;
typedef enum { ZS_SERIAL_KEEP = 0, ZS_SERIAL_INCREMENT, ZS_SERIAL_UNIXTIME, ZS_SERIAL_DATE } zs_serial_mode_t;   /* -N */

/* The private key of a DNSKEY of the zone (the keys of the zone that were not named: BIND dnssec-signzone without keys on the command line finds them in the key directory): fills *out
 * (zs_key_init(), active) and returns true, or returns false when there is none.  dnskey is the RDATA of the DNSKEY RR of the zone.  Called while the zone is read (in the sandbox: the
 * process opened what it needs before). */
typedef bool (*zs_keyload_t)(void *ud, uint8_t alg, uint16_t tag, const uint8_t *dnskey, size_t dnskey_len, zs_key_t *out);
/* The key that an RRSIG of the input names by (algorithm, key tag), when it is neither named nor in the DNSKEY RRset: its key file in the key directory (BIND keythatsigned()).  Fills *rdata
 * (DNSKEY RDATA, at most DNSSEC_DNSKEY_RDATA_MAX), *has_private (the private key file is there too), *elsewhere (that file says the key is kept elsewhere, "External:") and *active (its timing metadata do not say it is inactive) and returns true;
 * false: no such key file. */
typedef bool (*zs_keyfind_t)(void *ud, uint8_t alg, uint16_t tag, uint8_t *rdata, size_t *rdlen, bool *has_private, bool *elsewhere, bool *active);
/* The DS records of a delegation (BIND -g: dsset-<child> of the DS directory, or keyset-<child>): the records are valid until zs_sign_zone() returns.  child is the absolute name of the
 * delegation as the input writes it.  Returns the number of records (0: none), *recs is an array of records of type DS (their TTL is set by the engine). */
typedef size_t (*zs_dsload_t)(void *ud, const char *child, const dns_record_t *const **recs);

typedef struct {
    zs_key_t *keys;            /* the keys named on the command line; none (nkeys 0): the keys of the DNSKEY RRset that keyload finds */
    size_t nkeys;
    /* BIND 9.20 dnssec-signzone main() reads the keys of the DNSKEY RRset with their private keys (loadzonekeys(), keyload) before the keys named when no key is an argument
     * (only -k keys) or with -S: then they sign with the keys named (a key named that is one of them takes its place).  nkeys 0 is that too */
    bool zone_keys_first;
    /* The keys named are told apart by the keys themselves: two of them, or one of them and a key of the zone, may have the same algorithm and key tag (RFC 4034 appendix B), and each signs.
     * false: they are key files, which BIND 9.20 tells apart by algorithm and key tag: a key named takes the place of a key of the zone with its key tag (zs_key_replace()) */
    bool keys_distinct;
    /* A key named that could not be read (BIND loadexplicitkeys(): fatal): the error of the run, at the point BIND reports it (after the keys of the DNSKEY RRset when they come first) */
    const char *key_error;
    zs_keyload_t keyload;
    void *keyload_ud;
    const char *const *keyload_error;   /* set by keyload when the private key of a zone key is there and BIND would refuse its file: the run fails ("failed to load the zone keys: <this>"), as BIND's loadzonekeys() */
    zs_keyfind_t keyfind;
    void *keyfind_ud;
    bool remove_orphans;       /* -R: the signatures of a key that is not in the zone (not published) are removed; else they are kept while they are valid (BIND) */
    bool remove_inactive;      /* -Q: the signatures of a key that is no longer active are removed */
    uint32_t dnskey_expiration; /* -X: the end of the signatures of the DNSKEY RRset (0: expiration) */
    bool maxttl_set;           /* -M: no TTL of the zone is more than maxttl (the DNSKEY RRset, the SOA, the TTL of the NSEC records follow) */
    uint32_t maxttl;
    bool verify_new;           /* -a: every signature that is made is verified at once (counted in the statistics) */
    bool generate_ds;          /* -g: the DS RRset of every delegation is the one dsload gives (BIND: none found: the DS RRset goes) */
    zs_dsload_t dsload;
    void *dsload_ud;
    bool add_keys;             /* smart signing (-S): the published keys the DNSKEY RRset does not have are added to it; else the DNSKEY RRset is the input's, whatever the keys are (BIND) */
    /* Smart signing (BIND 9.20 dnssec-signzone -S): the keys of the zone (keyload), the keys named (keys) and the key files of the key directory (repo: what BIND findmatchingkeys() finds, key
     * format 1.3 only) are merged by their timing metadata at `now`: a key that is to be published is added to the DNSKEY RRset, one that is to be deleted or revoked is taken out of it, and what
     * signs is what the metadata say (BIND dns_dnssec_updatekeys()).  CDS and CDNSKEY RRs follow the SyncPublish / SyncDelete times (dns_dnssec_syncupdate()). */
    bool smart;
    const zs_key_t *repo;
    size_t nrepo;
    bool sync_cdnskey;         /* -G: cdnskey */
    unsigned sync_digests;     /* -G: cds:<digest>: bit (1 << digest type) for 1 (SHA-1), 2 (SHA-256), 4 (SHA-384) */
    bool dnskey_ttl_set;       /* -T: the TTL of the DNSKEY RRs that are added to a zone without a DNSKEY RRset (else the SOA TTL) */
    uint32_t dnskey_ttl;
    zs_mode_t mode;            /* which keys sign what: see zs_mode_t */
    bool no_check;             /* -P: what BIND checks before signing is a warning (the post-sign check is the caller's) */
    uint32_t now;              /* the clock (the validity of kept signatures, the serial) */
    uint32_t inception, expiration;      /* of the new signatures; expiration is the latest, a jitter is subtracted */
    uint32_t jitter;           /* each new signature expires up to jitter seconds before expiration (BIND -j) */
    uint32_t refresh;          /* a kept signature must be valid for more than this many seconds (BIND -i) */
    uint32_t serial_date_base; /* -N date: YYYYMMDD00 of the day of `now` in the local time zone (BIND dnssec-signzone: the local date; the caller asks for it before the sandbox, which cannot read the time zone file); 0: the date in UTC */
    zs_serial_mode_t serial_mode;
    /* The chain, as BIND 9.20 dnssec-signzone -3, -H, -A, -u: nsec3 is "-3 salt" (the salt is set too); iterations and optout count only when iter_set / optout_set (-H, -A: -A twice is
     * optout false and set); what is not set is what the zone's NSEC3PARAM says (and an NSEC chain stays an NSEC chain).  A chain the input has is kept: another kind or other parameters
     * need update_chain (-u); with -u and none of -3, -H, -A the zone is signed with NSEC. */
    bool nsec3, optout;
    bool iter_set, optout_set, update_chain;
    uint8_t salt[255];
    uint8_t salt_len;
    uint16_t iterations;
    int zonemd;                /* 0: none (a ZONEMD of the input is signed as it is, as BIND does), 1: SHA-384, 2: SHA-512 (the ZONEMD of the input is dropped and made again) */
    unsigned sign_flags;       /* DNSSEC_SIGN_DETERMINISTIC for known-answer tests */
    unsigned threads;          /* 0 or 1: one thread */
    bool no_reuse;             /* sign everything again */
} zs_params_t;

typedef struct {
    /* An RRset of the input, in canonical order within the zone (the records have the RRset's TTL; the SOA carries the new serial).  The
     * caller writes "<owner> <ttl> <class> <type> <rdata>" for them.  0 = ok. */
    int (*rrset)(void *ud, const char *owner, const dns_record_t *const *recs, size_t n);
    /* One line (LF-terminated) of a record the engine made.  0 = ok. */
    int (*line)(void *ud, const char *s, size_t len);
    /* A warning (no LF) */
    void (*warn)(void *ud, const char *msg);
    void *ud;
    /* The keys whose DS records BIND writes in dsset-<zone> (the keys of the key list that are not revoked, a zone-signing key only when its algorithm has no key-signing key; one call
     * per key, the DNSKEY RDATA), then a call with rdata NULL; ttl is the TTL BIND gives the DNSKEY RRs of the keyset file (the SOA minimum, not more than the SOA TTL).  Called before any
     * of the zone is written.  NULL: not asked. */
    int (*dskey)(void *ud, const uint8_t *rdata, size_t len, uint32_t ttl);
    /* A line of what BIND's report() prints while it merges the keys (smart signing: "Fetching example.test/ECDSAP256SHA256/12345 (KSK) from key repository.", "Removing expired key ... from DNSKEY RRset."), no LF.  NULL: not asked. */
    void (*info)(void *ud, const char *msg);
} zs_sink_t;

typedef struct {
    size_t rrsets_signed;        /* RRsets that have signatures */
    size_t sigs_new, sigs_kept, sigs_dropped;   /* dropped: RRSIGs of the input that were not kept */
    size_t duplicates;           /* duplicate RRs of the input (kept once) */
    size_t ttl_mismatches;       /* RRsets whose RRs had different TTLs (the TTL of the first was taken: BIND, RFC 2181 section 5.2) */
    size_t nsec_records;         /* NSEC or NSEC3 records */
    uint32_t serial_old, serial_new;
    uint32_t earliest_expiration;     /* of the signatures of the output, 0 when there are none */
    bool nsec3, optout;               /* the chain the zone got (what was asked for, and what the zone had) */
    size_t sigs_verified, sigs_verify_failed;     /* -a */
} zs_stats_t;

/* Signs the zone `domain` held by arena (the data outside the zone is dropped by the caller: zone_arena_drop_out_of_zone()).  0, or -1
 * with err.  The sink is called in the canonical order of the names; nothing of the output is held back except what a ZONEMD needs. */
int zs_sign_zone(const zone_arena_t *arena, const char *domain, const zs_params_t *p, const zs_sink_t *sink, zs_stats_t *st, char *err, size_t errlen);

/* the SOA serial that mode makes of old (BIND 9.20 -N): increment: old + 1, 0 becomes 1; unixtime / date: the clock / the date as YYYYMMDD00
 * when that is later in RFC 1982 order than old, else old + 1.  date_base is YYYYMMDD * 100 of today. */
uint32_t zs_next_serial(zs_serial_mode_t mode, uint32_t old, uint32_t now, uint32_t date_base);

#endif /* DNS_ZONE_SIGN_H */
