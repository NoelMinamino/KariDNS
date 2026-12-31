/*
 * dns_zone_krs_build.c - a zone image from a KRS1 stream (see dns_zone_krs_build.h).  The way of a transferred zone: records in an arena, the index, the frozen image.
 */
#include <stdlib.h>
#include <string.h>

#include "dns_zone_krs_build.h"
#include "dns_zone_krs_int.h"
#include "dns_zone_canon.h"
#include "dns_zone_settings.h"
#include "dns_utils.h"
#include "dns_wire.h"

#define RR_MAX (255 + 10 + 65535)

struct krs_build_s {
    krs_reader_t *r;
    zone_arena_t a;
    char *apex;
    uint8_t apex_wire[255];
    uint16_t apex_len;
    uint64_t max_records, max_bytes, bytes;
    krs_rc_t rc;
    const char *why;
    char *settings;
    size_t settings_len;
    size_t cap_loc, cap_range[2];         /* cap_range: of the definition that grows, the last one */
    bool tagged[2];                       /* some record has a location tag; an ECS tag */
    /* the owner that the records come for */
    uint8_t owner[255];
    uint16_t owner_len;
    size_t first;                         /* its first record in a.records */
    uint16_t *place;                      /* of its records, when they have places */
    size_t n_place, cap_place;
    char text[400];                       /* why a rule refuses the zone */
    uint8_t rr[RR_MAX], chk[65535];       /* (last: krs_new() leaves them as they are) */
};

static krs_rc_t fail(krs_build_t *b, krs_rc_t rc, const char *why) {
    b->why = why;
    return b->rc = rc;
}
static krs_rc_t oom(krs_build_t *b) { return fail(b, KRS_E_INTERNAL, "out of memory"); }

krs_build_t *krs_build_new(const char *apex, uint64_t max_records, uint64_t max_bytes) {
    krs_build_t *const b = krs_new(sizeof(*b), offsetof(krs_build_t, rr));
    if (!b) return NULL;
    zone_arena_init(&b->a);
    b->r = krs_reader_new(false);
    b->apex = strdup(apex);
    b->max_records = max_records;
    b->max_bytes = max_bytes;
    const long n = write_uncompressed_name_ext(b->apex_wire, 0, sizeof(b->apex_wire), apex, true);
    b->apex_len = n > 0 ? (uint16_t)n : 0;       /* (0 is no name that a stream has) */
    if (b->r && b->apex) return b;
    krs_build_free(b);
    return NULL;
}

void krs_build_free(krs_build_t *b) {
    if (!b) return;
    krs_reader_free(b->r);
    zone_arena_destroy(&b->a);
    free(b->apex);
    free(b->settings);
    free(b->place);
    free(b);
}

const char *krs_build_why(const krs_build_t *b) { return b->why ? b->why : ""; }
const char *krs_build_settings(const krs_build_t *b, size_t *len) {
    *len = b->settings_len;
    return b->settings;
}

/* ---- the tables ---- */

static krs_rc_t take_settings(krs_build_t *b, const char *text, size_t len) {
    if (!zone_settings_is_canonical(text, len)) return fail(b, KRS_E_MALFORMED, "the settings are not in the canonical form");
    if (!(b->settings = krs_calloc(len + 1, 1))) return oom(b);
    memcpy(b->settings, text, len);
    b->settings_len = len;
    return KRS_OK;
}

static krs_rc_t take_location(krs_build_t *b, const krs_item_t *it) {
    tinydns_location_entry_t *const v = krs_grow(b->a.locations, &b->cap_loc, (size_t)b->a.location_count + 1, sizeof(*v));
    if (!v) return oom(b);
    b->a.locations = v;
    tinydns_location_entry_t *const e = &v[b->a.location_count++];
    memset(e, 0, sizeof(*e));
    memcpy(e->code, it->u.location.code, 2);
    memcpy(e->prefix, it->u.location.net, 4);
    e->prefix_bits = it->u.location.bits;
    b->a.is_tinydns_format = true;
    return KRS_OK;
}

/* a new definition at the end of the kind's.  NULL: out of memory */
static ecs_tag_def_t *tag_def_new(krs_build_t *b, int kind, const char *tag, size_t len) {
    ecs_tag_def_t **const defs = kind ? &b->a.bind_ecs_tags : &b->a.bind_location_tags;
    int *const n = kind ? &b->a.bind_ecs_tag_count : &b->a.bind_location_tag_count;
    char *const text = krs_calloc(len + 1, 1);
    ecs_tag_def_t *v = *defs;
    if (text && (*n & (*n - 1)) == 0) v = realloc(*defs, (size_t)(*n ? 2 * *n : 1) * sizeof(*v));      /* (full at every power of two) */
    if (!text || !v) {
        free(text);
        return NULL;
    }
    *defs = v;
    memcpy(text, tag, len);
    b->cap_range[kind] = 0;
    v[*n] = (ecs_tag_def_t){ .tag = text };
    return &v[(*n)++];
}

static krs_rc_t take_range(krs_build_t *b, int kind, const krs_item_t *it) {
    const int n = kind ? b->a.bind_ecs_tag_count : b->a.bind_location_tag_count;
    ecs_tag_def_t *d = n ? &(kind ? b->a.bind_ecs_tags : b->a.bind_location_tags)[n - 1] : NULL;
    const size_t tl = it->u.range.tag_len;
    char text[INET6_ADDRSTRLEN + 5] = "any";
    if (!d || strlen(d->tag) != tl || memcmp(d->tag, it->u.range.tag, tl) != 0) d = tag_def_new(b, kind, it->u.range.tag, tl);
    if (!d) return oom(b);
    if (it->u.range.family) {
        const size_t l = inet_ntop(it->u.range.family == 1 ? AF_INET : AF_INET6, it->u.range.addr, text, INET6_ADDRSTRLEN) ? strlen(text) : 0;
        snprintf(text + l, sizeof(text) - l, "/%u", it->u.range.bits);
    }
    ecs_cidr_entry_t *const v = krs_grow(d->cidrs, &b->cap_range[kind], (size_t)d->cidr_count + 1, sizeof(*v));
    if (!v) return oom(b);
    d->cidrs = v;
    v[d->cidr_count] = (ecs_cidr_entry_t){ .cidr = strdup(text) };
    if (!v[d->cidr_count].cidr) return oom(b);
    if (!cidr_entry_parse(&v[d->cidr_count].parsed, text)) {
        free(v[d->cidr_count].cidr);
        return fail(b, KRS_E_MALFORMED, "a range of a tag that is no address");
    }
    d->cidr_count++;
    return KRS_OK;
}

/* Records with a tag and no range of the kind: nobody has the tag (4.4).  A definition without a range says so; with none at all the server would use those of its configuration */
static krs_rc_t close_tags(krs_build_t *b) {
    for (int k = 0; k < 2; k++)
        if (b->tagged[k] && (k ? b->a.bind_ecs_tag_count : b->a.bind_location_tag_count) == 0 && !tag_def_new(b, k, "none", 4)) return oom(b);
    return KRS_OK;
}

/* ---- the records ---- */

/* The records of an owner are all here (the reader has checked that their places are 0 to n - 1): they go where they stood in the zone */
static krs_rc_t close_owner(krs_build_t *b) {
    if (b->n_place) {
        dns_record_t *const t = krs_calloc(b->n_place, sizeof(*t));
        if (!t) return oom(b);
        for (size_t i = 0; i < b->n_place; i++) t[b->place[i]] = b->a.records[b->first + i];
        memcpy(b->a.records + b->first, t, b->n_place * sizeof(*t));
        free(t);
        b->n_place = 0;
    }
    b->first = b->a.count;
    return KRS_OK;
}

/* the record cannot be read: is it the record, or has the arena no memory for it?  An arena of its own says it */
static krs_rc_t unread(krs_build_t *b, size_t len) {
    zone_arena_t t;
    dns_record_t rec;
    zone_arena_init(&t);
    const bool good = zone_record_of_rr(b->rr, len, &t, b->chk, &rec) == 0;
    zone_arena_destroy(&t);
    return good ? oom(b) : fail(b, KRS_E_MALFORMED, "a record that this server cannot serve");
}

static bool take_attrs(krs_build_t *b, const krs_attrs_t *at, dns_record_t *rec) {
    char tag[KRS_TAG_MAX + 1];
    if (at->flags & KRS_A_LOC_TAG) {
        snprintf(tag, sizeof(tag), "%.*s", (int)at->loc_tag_len, at->loc_tag);
        if (!(rec->bind_location_tag = arena_strdup(&b->a, tag))) return false;
        b->tagged[0] = true;
    }
    if (at->flags & KRS_A_ECS_TAG) {
        snprintf(tag, sizeof(tag), "%.*s", (int)at->ecs_tag_len, at->ecs_tag);
        if (!(rec->ecs_subnet_tag = arena_strdup(&b->a, tag))) return false;
        b->tagged[1] = true;
    }
    memcpy(rec->tinydns_loc, at->location, 2);
    rec->tinydns_ttd = (time_t)at->time;
    rec->tinydns_ttl_countdown = (at->flags & KRS_A_COUNTDOWN) != 0;
    if (at->flags & (KRS_A_LOCATION | KRS_A_TIME)) b->a.is_tinydns_format = true;
    return true;
}

static krs_rc_t take_record(krs_build_t *b, const krs_rec_t *r) {
    krs_attrs_t at;
    if (b->owner_len == 0 || zone_canon_name_wire_cmp(r->owner, r->owner_len, b->owner, b->owner_len) != 0) {
        if (close_owner(b) != KRS_OK) return b->rc;
        memcpy(b->owner, r->owner, r->owner_len);
        b->owner_len = r->owner_len;
    }
    if (b->max_records && b->a.count >= b->max_records) return fail(b, KRS_E_LIMIT, "more records than max-zone-records");
    dns_record_t *const v = krs_grow(b->a.records, &b->a.records_cap, b->a.count + 1, sizeof(*v));
    if (!v) return oom(b);
    b->a.records = v;
    uint8_t *p = b->rr;
    memcpy(p, r->owner, r->owner_len);
    p += r->owner_len;
    const uint8_t head[10] = { (uint8_t)(r->type >> 8), (uint8_t)r->type, (uint8_t)(r->cls >> 8), (uint8_t)r->cls, (uint8_t)(r->ttl >> 24), (uint8_t)(r->ttl >> 16), (uint8_t)(r->ttl >> 8),
                               (uint8_t)r->ttl, (uint8_t)(r->rdlen >> 8), (uint8_t)r->rdlen };
    memcpy(p, head, 10);
    if (r->rdlen) memcpy(p + 10, r->rdata, r->rdlen);
    const size_t len = (size_t)r->owner_len + 10 + r->rdlen;
    dns_record_t *const rec = &v[b->a.count];
    const int rc = zone_record_of_rr(b->rr, len, &b->a, b->chk, rec);
    if (rc != 0) return rc == -1 ? oom(b) : unread(b, len);
    (void)krs_attrs_parse(r->attrs, r->attrs_len, &at);      /* (the reader has) */
    if (!take_attrs(b, &at, rec)) return oom(b);
    if (at.flags & KRS_A_PLACE) {
        uint16_t *const w = krs_grow(b->place, &b->cap_place, b->n_place + 1, sizeof(*w));
        if (!w) return oom(b);
        b->place = w;
        w[b->n_place++] = at.place;
    }
    b->a.count++;
    return KRS_OK;
}

static krs_rc_t take(krs_build_t *b, const krs_item_t *it) {
    switch (it->kind) {
    case KRS_ZONE:
        if (it->u.zone.apex_len == b->apex_len && memcmp(it->u.zone.apex, b->apex_wire, b->apex_len) == 0) return KRS_OK;
        return fail(b, KRS_E_MALFORMED, "the stream is of another zone");
    case KRS_SETTINGS: return take_settings(b, it->u.settings.text, it->u.settings.len);
    case KRS_LOCATION: return take_location(b, it);
    case KRS_LOC_TAG: return take_range(b, 0, it);
    case KRS_ECS_TAG: return take_range(b, 1, it);
    case KRS_RECORD: return take_record(b, &it->u.rec);
    default: return close_owner(b);                          /* END */
    }
}

krs_rc_t krs_build_add(krs_build_t *b, const uint8_t *data, size_t len) {
    krs_item_t it;
    if (b->rc != KRS_OK) return b->rc;
    b->bytes += len;
    if (b->max_bytes && b->bytes > b->max_bytes) return fail(b, KRS_E_LIMIT, "more octets than max-zone-bytes");
    krs_reader_feed(b->r, data, len);
    krs_rc_t rc;
    while ((rc = krs_reader_next(b->r, &it)) == KRS_OK)
        if (take(b, &it) != KRS_OK) return b->rc;
    return rc == KRS_MORE ? KRS_OK : fail(b, rc, krs_reader_why(b->r));
}

/* ---- the image ---- */

static krs_rc_t freeze(krs_build_t *b, const uint8_t id[KRS_ID_LEN], zone_image_t **img) {
    uint8_t mine[KRS_ID_LEN];
    char err[256];
    const krs_image_opts_t o = { .apex = b->apex, .settings = b->settings, .settings_len = b->settings_len };
    zone_arena_shrink_records(&b->a);
    if (zone_arena_check_soa_set(&b->a, b->apex, err, sizeof(err)) != 0) return fail(b, KRS_E_MALFORMED, "its SOA records are not those of one zone");
    if (!zone_arena_reference_soa(&b->a, b->apex)) return fail(b, KRS_E_MALFORMED, "there is no SOA record at the apex");
    if (build_zone_index(&b->a, true) != 0) return oom(b);
    parse_error_t pe;                     /* what zone_image_freeze() refuses too, without saying whether it was that or no memory */
    if (validate_zone_pdns_types(&b->a, &pe, b->text, sizeof(b->text)) != 0 || validate_zone_cname(&b->a, &pe, b->text, sizeof(b->text)) != 0 || validate_zone_rdata(&b->a, &pe, b->text, sizeof(b->text)) != 0)
        return strncmp(b->text, "out of memory", 13) == 0 ? oom(b) : fail(b, KRS_E_LIMIT, b->text);
    if (!(*img = zone_image_freeze(&b->a, b->apex))) return oom(b);
    const char *why = "";
    const krs_rc_t rc = krs_image_id(*img, &o, mine, NULL, &why);
    if (rc == KRS_OK && memcmp(mine, id, KRS_ID_LEN) == 0) return KRS_OK;
    zone_image_free(*img);
    *img = NULL;
    return rc == KRS_E_INTERNAL ? oom(b) : fail(b, KRS_E_MISMATCH, "this server would serve another content than the one that was sent");
}

krs_rc_t krs_build_finish(krs_build_t *b, uint8_t id[KRS_ID_LEN], zone_image_t **img) {
    *img = NULL;
    if (b->rc != KRS_OK) return b->rc;
    const krs_rc_t rc = krs_reader_finish(b->r, id);
    if (rc != KRS_OK) return fail(b, rc, krs_reader_why(b->r));
    if (!b->settings) return fail(b, KRS_E_MALFORMED, "a zone of a server without settings");
    return close_tags(b) == KRS_OK ? freeze(b, id, img) : b->rc;
}
