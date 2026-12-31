/*
 * dns_zone_krs.c - KRS1: the items of the canonical record stream, their checks, the writer and the reader (docs/krs1-spec.md).
 * The difference of two versions is in dns_zone_krs_diff.c, a zone image as a source in dns_zone_krs_image.c.
 */
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>

#include "dns_zone_krs.h"
#include "dns_zone_krs_int.h"
#include "dns_zone_canon.h"
#include "dns_utils.h"
#include "dns_wire.h"

#define KRS_HDR 4u                                     /* the length in front of an item */
#define KRS_OUT_SIZE (2 * (KRS_HDR + KRS_ITEM_MAX))    /* the writer's buffer: flushed when the longest item might not fit */
static const char k_hash_domain[] = "KRS1 content";

#ifdef KARIDNS_UNIT_TEST
int krs_test_fail_alloc;
bool krs_test_fail_hash;
static bool test_alloc_fails(void) { return krs_test_fail_alloc > 0 && --krs_test_fail_alloc == 0; }
#define HASH_FAILS() krs_test_fail_hash
#else
#define test_alloc_fails() false
#define HASH_FAILS() false
#endif

void *krs_calloc(size_t n, size_t size) { return test_alloc_fails() ? NULL : calloc(n ? n : 1, size); }

void *krs_new(size_t size, size_t zero) {
    void *const p = test_alloc_fails() ? NULL : malloc(size);
    if (p) memset(p, 0, zero);
#ifdef KARIDNS_UNIT_TEST
    if (p) memset((uint8_t *)p + zero, 0xa5, size - zero);      /* (whoever reads it before it was written is found) */
#endif
    return p;
}

void *krs_grow(void *p, size_t *cap, size_t need, size_t size) {
    if (need <= *cap) return p;
    size_t nc = *cap ? *cap : 16;
    while (nc < need) nc *= 2;
    void *np = test_alloc_fails() ? NULL : realloc(p, nc * size);
    if (np) *cap = nc;
    return np;
}

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { put16(p, (uint16_t)(v >> 16)); put16(p + 2, (uint16_t)v); }
static void put64(uint8_t *p, uint64_t v) { put32(p, (uint32_t)(v >> 32)); put32(p + 4, (uint32_t)v); }
static uint16_t get16(const uint8_t *p) { return (uint16_t)((unsigned)p[0] << 8 | p[1]); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)get16(p) << 16 | get16(p + 2); }
static uint64_t get64(const uint8_t *p) { return (uint64_t)get32(p) << 32 | get32(p + 4); }

static bool has_upper(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (p[i] >= 'A' && p[i] <= 'Z') return true;
    return false;
}

static void put_lower(uint8_t *out, const char *s, size_t n) {
    for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(s[i] >= 'A' && s[i] <= 'Z' ? s[i] + 32 : s[i]);
}

/* ------------------------------------------------------------------------------------------------------------
 * attributes and records (4.6, 4.7)
 * ------------------------------------------------------------------------------------------------------------ */
size_t krs_attrs_encode(const krs_attrs_t *a, uint8_t *out) {
    size_t n = 1;
    out[0] = a->flags;
    if (a->flags & KRS_A_LOC_TAG) {
        out[n++] = a->loc_tag_len;
        put_lower(out + n, a->loc_tag, a->loc_tag_len);
        n += a->loc_tag_len;
    }
    if (a->flags & KRS_A_ECS_TAG) {
        out[n++] = a->ecs_tag_len;
        put_lower(out + n, a->ecs_tag, a->ecs_tag_len);
        n += a->ecs_tag_len;
    }
    if (a->flags & KRS_A_LOCATION) {
        memcpy(out + n, a->location, 2);
        n += 2;
    }
    if (a->flags & KRS_A_TIME) {
        put64(out + n, (uint64_t)a->time);
        n += 8;
    }
    if (a->flags & KRS_A_PLACE) {
        put16(out + n, a->place);
        n += 2;
    }
    return n;
}

/* a tag: u8 length (1-63), lower case, no zero octet; the octets it takes, 0 = malformed */
static size_t tag_parse(const uint8_t *p, size_t avail, const char **tag, uint8_t *len) {
    if (avail < 2 || p[0] == 0 || p[0] > KRS_TAG_MAX || avail < 1 + (size_t)p[0]) return 0;
    if (memchr(p + 1, 0, p[0]) || has_upper(p + 1, p[0])) return 0;
    *tag = (const char *)p + 1;
    *len = p[0];
    return 1 + (size_t)p[0];
}

size_t krs_attrs_parse(const uint8_t *p, size_t avail, krs_attrs_t *a) {
    memset(a, 0, sizeof(*a));
    if (avail < 1 || (p[0] & ~0x3Fu) || (p[0] & (KRS_A_TIME | KRS_A_COUNTDOWN)) == KRS_A_COUNTDOWN) return 0;
    a->flags = p[0];
    size_t n = 1, t;
    if (a->flags & KRS_A_LOC_TAG) {
        if (!(t = tag_parse(p + n, avail - n, &a->loc_tag, &a->loc_tag_len))) return 0;
        n += t;
    }
    if (a->flags & KRS_A_ECS_TAG) {
        if (!(t = tag_parse(p + n, avail - n, &a->ecs_tag, &a->ecs_tag_len))) return 0;
        n += t;
    }
    if (a->flags & KRS_A_LOCATION) {
        if (avail - n < 2 || (p[n] == 0 && p[n + 1] == 0)) return 0;
        memcpy(a->location, p + n, 2);
        n += 2;
    }
    if (a->flags & KRS_A_TIME) {
        if (avail - n < 8 || (a->time = (int64_t)get64(p + n)) == 0) return 0;
        n += 8;
    }
    if (a->flags & KRS_A_PLACE) {
        if (avail - n < 2) return 0;
        a->place = get16(p + n);
        n += 2;
    }
    return n;
}

static int octets_cmp(const uint8_t *a, size_t la, const uint8_t *b, size_t lb) {
    const size_t m = la < lb ? la : lb;
    const int c = m ? memcmp(a, b, m) : 0;
    if (c != 0) return c < 0 ? -1 : 1;
    return la < lb ? -1 : la > lb;
}

static int owner_cmp(const krs_rec_t *a, const krs_rec_t *b) {
    if (a->owner_len == b->owner_len && memcmp(a->owner, b->owner, a->owner_len) == 0) return 0;
    return zone_canon_name_wire_cmp(a->owner, a->owner_len, b->owner, b->owner_len);
}

/* where the names begin whose letters do not count in the canonical form (RFC 4034 section 6.2, RFC 6840 section 5.1), and in *end where they end */
static size_t folded_names(const krs_rec_t *r, size_t *end) {
    const dns_rdata_name_layout_t *row = dns_rdata_name_row(r->type);
    size_t at = row && (row->flags & DNS_RDN_DOWNCASE) ? dns_rdata_names_off(row, r->rdata, r->rdlen) : r->rdlen;
    *end = at;
    for (unsigned k = 0; row && k < row->nnames && *end < r->rdlen; k++) {
        const size_t n = zone_canon_wire_name_len(r->rdata + *end, r->rdlen - *end);
        if (n == 0) break;
        *end += n;
    }
    return at;
}

/* RFC 4034 section 6.3 on the canonical forms of two RDATA of one type.  A length octet of a label is below 'A', so all octets of a name can be folded; and
 * as long as the octets are equal the names begin and end at the same places in both. */
static int rdata_cmp(const krs_rec_t *a, const krs_rec_t *b) {
    if (a->rdlen == b->rdlen && (a->rdlen == 0 || memcmp(a->rdata, b->rdata, a->rdlen) == 0)) return 0;
    size_t ea, eb;
    const size_t sa = folded_names(a, &ea), sb = folded_names(b, &eb), m = a->rdlen < b->rdlen ? a->rdlen : b->rdlen;
    for (size_t i = 0; i < m; i++) {
        uint8_t x = a->rdata[i], y = b->rdata[i];
        if (x == y) continue;
        if (i >= sa && i < ea && x >= 'A' && x <= 'Z') x |= 0x20;
        if (i >= sb && i < eb && y >= 'A' && y <= 'Z') y |= 0x20;
        if (x != y) return x < y ? -1 : 1;
    }
    return a->rdlen < b->rdlen ? -1 : a->rdlen > b->rdlen;
}

int krs_rec_cmp(const krs_rec_t *a, const krs_rec_t *b) {
    int c = owner_cmp(a, b);
    if (c != 0) return c;
    if (a->type != b->type) return a->type < b->type ? -1 : 1;
    if (a->cls != b->cls) return a->cls < b->cls ? -1 : 1;
    if ((c = rdata_cmp(a, b)) != 0) return c;
    /* the attributes without the place; a record that has one is compared with one that has none (a difference) as if it had none */
    const size_t la = (size_t)a->attrs_len - (a->attrs[0] & KRS_A_PLACE ? 2 : 0), lb = (size_t)b->attrs_len - (b->attrs[0] & KRS_A_PLACE ? 2 : 0);
    const uint8_t fa = a->attrs[0] & (uint8_t)~KRS_A_PLACE, fb = b->attrs[0] & (uint8_t)~KRS_A_PLACE;
    if (fa != fb) return fa < fb ? -1 : 1;
    return octets_cmp(a->attrs + 1, la - 1, b->attrs + 1, lb - 1);
}

bool krs_rec_same(const krs_rec_t *a, const krs_rec_t *b) {
    return a->type == b->type && a->cls == b->cls && a->ttl == b->ttl && octets_cmp(a->owner, a->owner_len, b->owner, b->owner_len) == 0 &&
           octets_cmp(a->rdata, a->rdlen, b->rdata, b->rdlen) == 0 && octets_cmp(a->attrs, a->attrs_len, b->attrs, b->attrs_len) == 0;
}

void krs_owner_add(krs_owner_t *o, uint16_t type) {
    o->n++;
    if (type == 5) o->cname++;
    else if (type == 6) o->soa++;
    else if (type == 39) o->dname++;
    else if (type == 51) o->nsec3param++;
    if (type != 5 && type != 46 && type != 47) o->beside++;
}

/* 4.8 */
bool krs_owner_ordered(const krs_owner_t *o) { return o->soa > 1 || o->cname > 1 || o->dname > 1 || o->nsec3param > 1 || (o->cname && o->beside); }

/* ------------------------------------------------------------------------------------------------------------
 * one item: encode and parse
 * ------------------------------------------------------------------------------------------------------------ */

/* kind and body at out (KRS_ITEM_MAX octets); the length, 0 when it cannot fit any item.  What is wrong otherwise is found by item_parse(). */
static size_t item_encode(const krs_item_t *it, bool diff, uint8_t *out) {
    uint8_t *p = out;
    *p++ = (uint8_t)it->kind;
    switch (it->kind) {
    case KRS_ZONE:
        if (it->u.zone.apex_len > 255) return 0;
        put16(p, 1);
        memcpy(p + 2, it->u.zone.apex, it->u.zone.apex_len);
        p += 2 + it->u.zone.apex_len;
        break;
    case KRS_SETTINGS:
        if (it->u.settings.len > KARIDNS_SETTINGS_MAX) return 0;
        memcpy(p, it->u.settings.text, it->u.settings.len);
        p += it->u.settings.len;
        break;
    case KRS_LOCATION:
        memcpy(p, it->u.location.code, 2);
        p[2] = it->u.location.bits;
        memcpy(p + 3, it->u.location.net, 4);
        p += 7;
        break;
    case KRS_LOC_TAG:
    case KRS_ECS_TAG:
        *p++ = it->u.range.tag_len;
        put_lower(p, it->u.range.tag, it->u.range.tag_len);
        p += it->u.range.tag_len;
        *p++ = it->u.range.family;
        if (it->u.range.family != 0) {
            const size_t al = it->u.range.family == 1 ? 4 : 16;
            *p++ = it->u.range.bits;
            memcpy(p, it->u.range.addr, al);
            p += al;
        }
        break;
    case KRS_RECORD:
    case KRS_DELETE: {
        const krs_rec_t *r = &it->u.rec;
        if (r->owner_len > 255 || r->attrs_len > KRS_ATTR_MAX) return 0;
        memcpy(p, r->owner, r->owner_len);
        p += r->owner_len;
        put16(p, r->type);
        put16(p + 2, r->cls);
        put32(p + 4, r->ttl);
        put16(p + 8, r->rdlen);
        p += 10;
        if (r->rdlen) memcpy(p, r->rdata, r->rdlen);
        p += r->rdlen;
        memcpy(p, r->attrs, r->attrs_len);
        p += r->attrs_len;
        break;
    }
    case KRS_VERSIONS:
        memcpy(p, it->u.versions.from, KRS_ID_LEN);
        memcpy(p + KRS_ID_LEN, it->u.versions.to, KRS_ID_LEN);
        p[2 * KRS_ID_LEN] = it->u.versions.flags;
        p += 2 * KRS_ID_LEN + 1;
        break;
    case KRS_END:
        if (diff) {
            put64(p, it->u.end.deletes);
            p += 8;
        }
        put64(p, it->u.end.records);
        p += 8;
        break;
    }
    return (size_t)(p - out);
}

#define BAD(text) do { *why = (text); return KRS_E_MALFORMED; } while (0)

static bool bits_behind_prefix(const uint8_t *addr, size_t alen, unsigned bits) {
    for (size_t i = 0; i < alen; i++) {
        const unsigned at = 8 * (unsigned)i, in = bits >= at + 8 ? 8 : bits > at ? bits - at : 0;
        if (addr[i] & (0xFFu >> in)) return true;
    }
    return false;
}

static krs_rc_t rec_parse(const uint8_t *p, size_t n, krs_rec_t *r, const char **why) {
    const size_t ol = zone_canon_wire_name_len(p, n);
    if (ol == 0) BAD("a record whose owner is not a domain name");
    if (n - ol < 10) BAD("a record that is cut short");
    r->owner = p;
    r->owner_len = (uint16_t)ol;
    r->type = get16(p + ol);
    r->cls = get16(p + ol + 2);
    r->ttl = get32(p + ol + 4);
    r->rdlen = get16(p + ol + 8);
    r->rdata = p + ol + 10;
    if (r->rdlen > n - ol - 10) BAD("RDATA that runs past the end of its record");
    if (r->cls != 1) BAD("a record of another class than IN");
    if (r->type == 0 || is_meta_rrtype(r->type)) BAD("a record of a type that cannot be zone data");
    if (r->ttl > 0x7FFFFFFFu) BAD("a TTL above 2^31 - 1 (RFC 2181 section 8)");
    if (r->type == DNS_TYPE_PDNS_ALIAS && !pdns_alias_rdata_ok(r->rdata, r->rdlen)) BAD("malformed ALIAS RDATA");
    if (r->type == DNS_TYPE_PDNS_LUA && !pdns_lua_rdata_ok(r->rdata, r->rdlen)) BAD("malformed LUA RDATA");
    const char *w = NULL;
    if (dns_rdata_structure_check(r->type, r->rdata, r->rdlen, &w) != DNS_RDF_OK) BAD(w ? w : "RDATA that does not have the structure of its type");
    /* the names in the RDATA: whole and without compression, and nothing behind them that the type does not have */
    const dns_rdata_name_layout_t *lay = dns_rdata_name_layout(r->type);
    if (lay) {
        size_t at = lay->skip;
        for (unsigned k = 0; k < lay->nnames; k++) {
            const size_t l = at < r->rdlen ? zone_canon_wire_name_len(r->rdata + at, r->rdlen - at) : 0;
            if (l == 0) BAD("RDATA with something else than an uncompressed domain name in the place of one");
            at += l;
        }
        if (!dns_rdata_has_structure_rule(r->type) && at + lay->tail != r->rdlen) BAD("RDATA of the wrong length for its type");
    }
    krs_attrs_t a;
    r->attrs = r->rdata + r->rdlen;
    const size_t left = n - ol - 10 - r->rdlen, al = krs_attrs_parse(r->attrs, left, &a);
    if (al == 0 || al != left) BAD("malformed attributes of a record");
    r->attrs_len = (uint16_t)al;
    return KRS_OK;
}

/* the n octets (kind and body, n > 0) at p, which stay there: the item points into them */
static krs_rc_t item_parse(const uint8_t *p, size_t n, bool diff, krs_item_t *it, const char **why) {
    memset(it, 0, sizeof(*it));
    it->kind = (krs_kind_t)p[0];
    p++;
    n--;
    switch (it->kind) {
    case KRS_ZONE:
        if (n < 3 || get16(p) != 1) BAD("a ZONE item that is not of class IN");
        if (zone_canon_wire_name_len(p + 2, n - 2) != n - 2 || has_upper(p + 2, n - 2)) BAD("the zone name is not a domain name in lower case");
        it->u.zone.apex = p + 2;
        it->u.zone.apex_len = (uint16_t)(n - 2);
        return KRS_OK;
    case KRS_SETTINGS:
        if (n == 0) BAD("empty settings");
        if (n > KARIDNS_SETTINGS_MAX) {
            *why = "settings of more than 32768 octets";
            return KRS_E_LIMIT;
        }
        for (size_t i = 0; i < n; i++)
            if (p[i] != '\n' && (p[i] < 0x20 || p[i] > 0x7E)) BAD("settings with an octet that is no text");
        it->u.settings.text = (const char *)p;
        it->u.settings.len = (uint32_t)n;
        return KRS_OK;
    case KRS_LOCATION:
        if (n != 7 || p[2] > 32 || bits_behind_prefix(p + 3, 4, p[2])) BAD("a malformed tinydns location");
        memcpy(it->u.location.code, p, 2);
        it->u.location.bits = p[2];
        memcpy(it->u.location.net, p + 3, 4);
        return KRS_OK;
    case KRS_LOC_TAG:
    case KRS_ECS_TAG: {
        const size_t t = tag_parse(p, n, &it->u.range.tag, &it->u.range.tag_len);
        if (t == 0 || n == t || p[t] > 2) BAD("a malformed tag definition");
        const uint8_t fam = p[t];
        const size_t al = fam == 1 ? 4 : 16;
        it->u.range.family = fam;
        if (fam == 0 ? n != t + 1 : n != t + 2 + al || p[t + 1] > 8 * al || bits_behind_prefix(p + t + 2, al, p[t + 1])) BAD("a malformed address range in a tag definition");
        if (fam != 0) {
            it->u.range.bits = p[t + 1];
            memcpy(it->u.range.addr, p + t + 2, al);
        }
        return KRS_OK;
    }
    case KRS_RECORD:
    case KRS_DELETE:
        return rec_parse(p, n, &it->u.rec, why);
    case KRS_VERSIONS:
        if (n != 2 * KRS_ID_LEN + 1 || (p[2 * KRS_ID_LEN] & ~KRS_VF_HEAD)) BAD("a malformed VERSIONS item");
        memcpy(it->u.versions.from, p, KRS_ID_LEN);
        memcpy(it->u.versions.to, p + KRS_ID_LEN, KRS_ID_LEN);
        it->u.versions.flags = p[2 * KRS_ID_LEN];
        return KRS_OK;
    case KRS_END:
        if (n != (diff ? 16u : 8u)) BAD("a malformed END item");
        if (diff) it->u.end.deletes = get64(p);
        it->u.end.records = get64(p + (diff ? 8 : 0));
        return KRS_OK;
    }
    BAD("an item of an unknown kind");
}

/* ------------------------------------------------------------------------------------------------------------
 * the checks across items (3, 4.3 to 4.8, 7): one state for the writer and for the reader
 * ------------------------------------------------------------------------------------------------------------ */

/* the rows of the table of section 3 as they follow each other; the kinds of a row do not go back to an earlier one */
enum { ROW_NONE = 0, ROW_ZONE, ROW_VERSIONS, ROW_SETTINGS, ROW_LOCATION, ROW_LOC_TAG, ROW_ECS_TAG, ROW_RECORDS, ROW_END };

typedef struct {
    bool diff, new_head;
    int last;                             /* the ROW_ of the last item */
    uint8_t apex[255];
    uint16_t apex_len;
    uint8_t loc_key[5];                   /* of the last location */
    uint32_t n_loc, n_defs[2], n_ranges;
    uint8_t tag[KRS_TAG_MAX], tag_len;    /* of the last range */
    uint64_t n_records, n_deletes;
    bool has_prev, prev_deleted;          /* prev_deleted: the last record was a DELETE item */
    krs_rec_t prev;                       /* the last record; its octets are in prev_buf */
    krs_owner_t owner;                    /* the records of the owner so far */
    bool placed;
    uint32_t place_top;                   /* the highest place of the owner */
    uint8_t places[KRS_PLACE_MAX / 8];
    uint8_t prev_buf[KRS_ITEM_MAX];       /* (last: krs_new() leaves it as it is) */
} krs_check_t;

#define ORDER(text) do { *why = (text); return KRS_E_ORDER; } while (0)
#define LIMIT(text) do { *why = (text); return KRS_E_LIMIT; } while (0)

/* is the owner the apex or below it?  (letter case does not count) */
static bool owner_in_zone(const krs_check_t *c, const krs_rec_t *r) {
    if (r->owner_len < c->apex_len) return false;
    size_t i = 0;
    const size_t at = (size_t)r->owner_len - c->apex_len;
    while (i < at) i += 1 + (size_t)r->owner[i];      /* the end of the name must begin at a label */
    if (i != at) return false;
    for (i = 0; i < c->apex_len; i++) {
        uint8_t o = r->owner[at + i];
        if (o >= 'A' && o <= 'Z') o |= 0x20;
        if (o != c->apex[i]) return false;
    }
    return true;
}

/* the end of an owner (KRS1): all of its places, or none (4.8) */
static krs_rc_t owner_close(krs_check_t *c, const char **why) {
    if (c->owner.n == 0) return KRS_OK;
    if (c->placed) {
        memset(c->places, 0, c->place_top / 8 + 1);
        if (c->place_top != c->owner.n - 1) ORDER("the places of the records of an owner have a gap");
    }
    if (krs_owner_ordered(&c->owner) != c->placed)
        ORDER(c->placed ? "places at an owner whose records have no order" : "no places at an owner whose records have an order");
    memset(&c->owner, 0, sizeof(c->owner));
    c->place_top = 0;
    return KRS_OK;
}

/* KRS1: the owner of r goes on, or a new one begins */
static krs_rc_t check_places(krs_check_t *c, const krs_rec_t *r, bool new_owner, const char **why) {
    const bool placed = (r->attrs[0] & KRS_A_PLACE) != 0;
    if (new_owner) {
        krs_rc_t rc = owner_close(c, why);
        if (rc != KRS_OK) return rc;
        c->placed = placed;
    } else {
        if (placed != c->placed) ORDER("some records of an owner have a place and some have none");
    }
    krs_owner_add(&c->owner, r->type);
    if (placed) {
        const uint16_t pl = get16(r->attrs + r->attrs_len - 2);
        if (c->places[pl >> 3] & (1u << (pl & 7))) ORDER("two records of an owner have one place");
        c->places[pl >> 3] |= (uint8_t)(1u << (pl & 7));
        if (pl > c->place_top) c->place_top = pl;
    }
    return KRS_OK;
}

static krs_rc_t check_record(krs_check_t *c, const krs_rec_t *r, bool deleted, const char **why) {
    if (!owner_in_zone(c, r)) BAD("a record whose owner is not in the zone");
    const int cmp = c->has_prev ? krs_rec_cmp(&c->prev, r) : -1;
    if (cmp > 0) ORDER("a record is out of order");
    if (cmp == 0) {      /* a difference can replace a record: the old one, then the new one */
        if (!c->prev_deleted || deleted) ORDER("a record is there twice");
        if (krs_rec_same(&c->prev, r)) ORDER("a difference that removes a record and adds the same one");
    }
    c->prev_deleted = deleted;
    if (!c->diff) {
        const krs_rc_t rc = check_places(c, r, !c->has_prev || owner_cmp(&c->prev, r) != 0, why);
        if (rc != KRS_OK) return rc;
    }
    /* the record is kept for the comparison with the next one: owner, RDATA and attributes one behind the other */
    uint8_t *b = c->prev_buf;
    c->prev = *r;
    c->prev.owner = b;
    memcpy(b, r->owner, r->owner_len);
    b += r->owner_len;
    c->prev.rdata = b;
    if (r->rdlen) memcpy(b, r->rdata, r->rdlen);
    b += r->rdlen;
    c->prev.attrs = b;
    memcpy(b, r->attrs, r->attrs_len);
    c->has_prev = true;
    return KRS_OK;
}

static krs_rc_t check_range(krs_check_t *c, const krs_item_t *it, bool first, const char **why) {
    const int k = it->kind == KRS_ECS_TAG;
    if (first || c->tag_len != it->u.range.tag_len || memcmp(c->tag, it->u.range.tag, c->tag_len) != 0) {
        if (c->n_defs[k]++ == KRS_TAGDEF_MAX) LIMIT("more than 4096 tag definitions of one kind");
        c->tag_len = it->u.range.tag_len;
        memcpy(c->tag, it->u.range.tag, c->tag_len);
    }
    if (c->n_ranges++ == KRS_RANGE_MAX) LIMIT("more than 65536 address ranges in the tag definitions");
    return KRS_OK;
}

static int row_of(krs_kind_t kind) {
    switch (kind) {
    case KRS_ZONE: return ROW_ZONE;
    case KRS_VERSIONS: return ROW_VERSIONS;
    case KRS_SETTINGS: return ROW_SETTINGS;
    case KRS_LOCATION: return ROW_LOCATION;
    case KRS_LOC_TAG: return ROW_LOC_TAG;
    case KRS_ECS_TAG: return ROW_ECS_TAG;
    case KRS_RECORD:
    case KRS_DELETE: return ROW_RECORDS;
    case KRS_END: return ROW_END;
    }
    return ROW_NONE;
}

static krs_rc_t check_item(krs_check_t *c, const krs_item_t *it, const char **why) {
    const int row = row_of(it->kind), last = c->last;
    if (!c->diff && (it->kind == KRS_VERSIONS || it->kind == KRS_DELETE)) BAD("an item of a difference in a zone");
    if ((last == ROW_NONE) != (row == ROW_ZONE)) ORDER("the ZONE item is not the first one, or is there twice");
    if (c->diff && (last == ROW_ZONE) != (row == ROW_VERSIONS)) ORDER("the VERSIONS item is not the second one, or is there twice");
    if (last == ROW_END) ORDER("an item behind the END item");
    if (row < last || (row == last && row == ROW_SETTINGS)) ORDER("an item is behind one of a later kind, or the settings are there twice");
    if (c->diff && !c->new_head && row >= ROW_SETTINGS && row <= ROW_ECS_TAG) ORDER("items of a new head that VERSIONS does not announce");
    c->last = row;
    switch (it->kind) {
    case KRS_ZONE:
        c->apex_len = it->u.zone.apex_len;
        memcpy(c->apex, it->u.zone.apex, c->apex_len);
        break;
    case KRS_VERSIONS:
        c->new_head = (it->u.versions.flags & KRS_VF_HEAD) != 0;
        break;
    case KRS_SETTINGS:
        break;                                        /* (item_parse() has checked all of it) */
    case KRS_LOCATION: {
        uint8_t key[5] = { it->u.location.bits };
        memcpy(key + 1, it->u.location.net, 4);
        if (row == last && memcmp(c->loc_key, key, 5) >= 0) ORDER("a tinydns location is out of order, or there twice");
        memcpy(c->loc_key, key, 5);
        if (c->n_loc++ == KRS_LOCATION_MAX) LIMIT("more than 4096 tinydns locations");
        break;
    }
    case KRS_LOC_TAG:
    case KRS_ECS_TAG:
        return check_range(c, it, row != last, why);
    case KRS_DELETE:
        c->n_deletes++;
        return check_record(c, &it->u.rec, true, why);
    case KRS_RECORD:
        c->n_records++;
        return check_record(c, &it->u.rec, false, why);
    case KRS_END:
        if (it->u.end.records != c->n_records || it->u.end.deletes != c->n_deletes) BAD("the END item has another number of records");
        return owner_close(c, why);
    }
    return KRS_OK;
}

/* ------------------------------------------------------------------------------------------------------------
 * the hash of the stream (6)
 * ------------------------------------------------------------------------------------------------------------ */
static EVP_MD_CTX *hash_new(void) {
    EVP_MD_CTX *md = HASH_FAILS() ? NULL : EVP_MD_CTX_new();
    if (md && EVP_DigestInit_ex(md, EVP_sha384(), NULL) == 1 && EVP_DigestUpdate(md, k_hash_domain, sizeof(k_hash_domain) - 1) == 1) return md;
    EVP_MD_CTX_free(md);
    return NULL;
}

static bool hash_add(EVP_MD_CTX *md, const uint8_t *p, size_t n) { return !HASH_FAILS() && EVP_DigestUpdate(md, p, n) == 1; }

static bool hash_end(EVP_MD_CTX *md, uint8_t id[KRS_ID_LEN]) {
    unsigned len = 0;
    return !HASH_FAILS() && EVP_DigestFinal_ex(md, id, &len) == 1 && len == KRS_ID_LEN;
}

static const char *magic_of(bool diff) { return diff ? "KRD1" : "KRS1"; }

/* ------------------------------------------------------------------------------------------------------------
 * writer
 * ------------------------------------------------------------------------------------------------------------ */
struct krs_writer_s {
    krs_sink_fn sink;
    void *ud;
    EVP_MD_CTX *md;                       /* NULL for a difference */
    const char *why;
    krs_rc_t rc;
    uint64_t size;
    size_t len;
    krs_check_t c;                        /* (behind its first part nothing is cleared: krs_new()) */
    uint8_t out[KRS_OUT_SIZE];
};

krs_writer_t *krs_writer_new(bool diff, krs_sink_fn sink, void *ud) {
    krs_writer_t *w = krs_new(sizeof(*w), offsetof(krs_writer_t, c) + offsetof(krs_check_t, prev_buf));
    if (!w) return NULL;
    w->sink = sink;
    w->ud = ud;
    w->c.diff = diff;
    if (!diff && !(w->md = hash_new())) {
        free(w);
        return NULL;
    }
    memcpy(w->out, magic_of(diff), 4);
    w->len = 4;
    return w;
}

void krs_writer_free(krs_writer_t *w) {
    if (!w) return;
    EVP_MD_CTX_free(w->md);
    free(w);
}

const char *krs_writer_why(const krs_writer_t *w) { return w->why ? w->why : ""; }

static krs_rc_t writer_fail(krs_writer_t *w, krs_rc_t rc, const char *why) {
    w->why = why;
    return w->rc = rc;
}

static krs_rc_t writer_flush(krs_writer_t *w) {
    if (w->md && !hash_add(w->md, w->out, w->len)) return writer_fail(w, KRS_E_INTERNAL, "the hash function failed");
    if (w->sink && w->sink(w->ud, w->out, w->len) != 0) return writer_fail(w, KRS_E_SINK, "the output was not taken");
    w->size += w->len;
    w->len = 0;
    return KRS_OK;
}

krs_rc_t krs_writer_put(krs_writer_t *w, const krs_item_t *it) {
    if (w->rc != KRS_OK) return w->rc;
    if (sizeof(w->out) - w->len < KRS_HDR + KRS_ITEM_MAX && writer_flush(w) != KRS_OK) return w->rc;
    krs_item_t end;
    if (it->kind == KRS_END) {
        end = *it;
        end.u.end.records = w->c.n_records;
        end.u.end.deletes = w->c.n_deletes;
        it = &end;
    }
    uint8_t *p = w->out + w->len;
    const size_t n = item_encode(it, w->c.diff, p + KRS_HDR);
    if (n == 0) return writer_fail(w, KRS_E_LIMIT, "an item that is longer than the format allows");
    put32(p, (uint32_t)n);
    krs_item_t back;
    if ((w->rc = item_parse(p + KRS_HDR, n, w->c.diff, &back, &w->why)) != KRS_OK) return w->rc;
    if ((w->rc = check_item(&w->c, &back, &w->why)) != KRS_OK) return w->rc;
    w->len += KRS_HDR + n;
    return KRS_OK;
}

krs_rc_t krs_writer_finish(krs_writer_t *w, uint8_t *id, uint64_t *size) {
    if (w->rc != KRS_OK) return w->rc;
    if (w->c.last != ROW_END) return writer_fail(w, KRS_E_TRUNCATED, "the END item is missing");
    if (writer_flush(w) != KRS_OK) return w->rc;
    if (size) *size = w->size;
    if (id && (!w->md || !hash_end(w->md, id))) return writer_fail(w, KRS_E_INTERNAL, "the hash function failed");
    return KRS_OK;
}

/* ------------------------------------------------------------------------------------------------------------
 * reader
 * ------------------------------------------------------------------------------------------------------------ */
struct krs_reader_s {
    EVP_MD_CTX *md;                       /* NULL for a difference */
    const char *why;
    krs_rc_t rc;
    const uint8_t *in, *hashed;           /* the rest of the chunk; what of it has been read and not hashed begins at hashed */
    size_t left;
    bool magic;                           /* the magic has been read */
    size_t have;                          /* octets of an element that the end of a chunk has cut, in buf */
    krs_check_t c;                        /* (as in the writer) */
    uint8_t buf[KRS_HDR + KRS_ITEM_MAX];
};

krs_reader_t *krs_reader_new(bool diff) {
    krs_reader_t *r = krs_new(sizeof(*r), offsetof(krs_reader_t, c) + offsetof(krs_check_t, prev_buf));
    if (!r) return NULL;
    r->c.diff = diff;
    if (!diff && !(r->md = hash_new())) {
        free(r);
        return NULL;
    }
    return r;
}

void krs_reader_free(krs_reader_t *r) {
    if (!r) return;
    EVP_MD_CTX_free(r->md);
    free(r);
}

const char *krs_reader_why(const krs_reader_t *r) { return r->why ? r->why : ""; }

static krs_rc_t reader_fail(krs_reader_t *r, krs_rc_t rc, const char *why) {
    r->why = why;
    return r->rc = rc;
}

/* what has been read of the chunk goes into the hash (at the end of a chunk, not item by item) */
static krs_rc_t reader_hash(krs_reader_t *r) {
    if (r->md && r->in != r->hashed && !hash_add(r->md, r->hashed, (size_t)(r->in - r->hashed))) return reader_fail(r, KRS_E_INTERNAL, "the hash function failed");
    r->hashed = r->in;
    return KRS_OK;
}

void krs_reader_feed(krs_reader_t *r, const uint8_t *data, size_t len) {
    r->in = r->hashed = data;
    r->left = len;
}

/* the first `need` octets of the element that begins in buf or in the chunk (need <= sizeof(buf)); NULL: the chunk ends before that, and
 * what there is of the element is in buf */
static const uint8_t *reader_need(krs_reader_t *r, size_t need) {
    if (r->have == 0 && r->left >= need) return r->in;
    if (r->have < need) {
        const size_t want = need - r->have, n = want < r->left ? want : r->left;
        if (n) {
            memcpy(r->buf + r->have, r->in, n);
            r->have += n;
            r->in += n;
            r->left -= n;
        }
    }
    return r->have >= need ? r->buf : NULL;
}

/* the element of n octets that reader_need() gave has been read */
static void reader_used(krs_reader_t *r, size_t n) {
    if (r->have) {
        r->have = 0;
    } else {
        r->in += n;
        r->left -= n;
    }
}

krs_rc_t krs_reader_next(krs_reader_t *r, krs_item_t *it) {
    if (r->rc != KRS_OK) return r->rc;
    const uint8_t *p;
    if (!r->magic) {
        if (!(p = reader_need(r, 4))) goto more;
        if (memcmp(p, magic_of(r->c.diff), 4) != 0) return reader_fail(r, KRS_E_MALFORMED, "not the beginning of this format and version");
        reader_used(r, 4);
        r->magic = true;
    }
    if (r->c.last == ROW_END) {
        if (r->left) return reader_fail(r, KRS_E_MALFORMED, "octets behind the END item");
        goto more;                                    /* (whether something follows is known when the input ends: krs_reader_finish()) */
    }
    if (!(p = reader_need(r, KRS_HDR))) goto more;
    const uint32_t n = get32(p);
    if (n == 0 || n > KRS_ITEM_MAX) return reader_fail(r, KRS_E_MALFORMED, "an item with a length that no item has");
    if (!(p = reader_need(r, KRS_HDR + (size_t)n))) goto more;
    if ((r->rc = item_parse(p + KRS_HDR, n, r->c.diff, it, &r->why)) != KRS_OK) return r->rc;
    if ((r->rc = check_item(&r->c, it, &r->why)) != KRS_OK) return r->rc;
    reader_used(r, KRS_HDR + (size_t)n);
    return KRS_OK;
more:
    return reader_hash(r) != KRS_OK ? r->rc : KRS_MORE;
}

krs_rc_t krs_reader_finish(krs_reader_t *r, uint8_t *id) {
    if (r->rc != KRS_OK) return r->rc;
    if (r->c.last != ROW_END) return reader_fail(r, KRS_E_TRUNCATED, "the input ended before the END item");
    if (r->left) return reader_fail(r, KRS_E_MALFORMED, "octets behind the END item");
    if (reader_hash(r) != KRS_OK) return r->rc;
    if (id && (!r->md || !hash_end(r->md, id))) return reader_fail(r, KRS_E_INTERNAL, "the hash function failed");
    return KRS_OK;
}

static krs_rc_t reader_src_next(void *ud, krs_item_t *it) {
    krs_reader_t *r = ud;
    const krs_rc_t rc = krs_reader_next(r, it);
    return rc == KRS_MORE && r->c.last == ROW_END ? KRS_DONE : rc;
}
static const char *reader_src_why(const void *ud) {
    const krs_reader_t *r = ud;
    return r->rc == KRS_OK ? "the input ended before the END item" : krs_reader_why(r);
}
krs_src_t krs_reader_src(krs_reader_t *r) { return (krs_src_t){ reader_src_next, reader_src_why, r }; }

/* ------------------------------------------------------------------------------------------------------------ */

krs_rc_t krs_pull(krs_src_t *src, krs_item_t *it, const char **why) {
    krs_rc_t rc = src->next(src->ud, it);
    if (rc == KRS_MORE) rc = KRS_E_TRUNCATED;
    if (rc < 0) *why = src->why(src->ud);
    return rc;
}

krs_rc_t krs_copy(krs_src_t *src, krs_writer_t *w, uint8_t *id, uint64_t *size, const char **why) {
    krs_item_t it;
    krs_rc_t rc;
    while ((rc = krs_pull(src, &it, why)) == KRS_OK) {
        if ((rc = krs_writer_put(w, &it)) != KRS_OK) {
            *why = krs_writer_why(w);
            return rc;
        }
    }
    if (rc != KRS_DONE) return rc;
    if ((rc = krs_writer_finish(w, id, size)) != KRS_OK) *why = krs_writer_why(w);
    return rc;
}

void krs_id_text(const uint8_t id[KRS_ID_LEN], char out[KRS_ID_TEXT_SIZE]) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < KRS_ID_LEN; i++) {
        out[2 * i] = hex[id[i] >> 4];
        out[2 * i + 1] = hex[id[i] & 15];
    }
    out[2 * KRS_ID_LEN] = '\0';
}
