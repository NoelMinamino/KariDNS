/*
 * dns_zone_krs_image.c - a zone image as a source of KRS1 items (docs/krs1-spec.md section 4), and the content id of a zone.
 *
 * The image has its owners in the canonical order (canon[], RFC 4034 section 6.1), so the zone is walked once and only the records of one
 * owner are sorted at a time: no sort of the whole zone, and no memory for more than the records of one owner.
 */
#include <stdlib.h>
#include <string.h>

#include "dns_zone_krs.h"
#include "dns_zone_krs_int.h"
#include "dns_zone_canon.h"
#include "dns_utils.h"
#include "dns_wire.h"

typedef struct {
    krs_rec_t r;
    uint32_t seq;                         /* position among the records of the owner, in the order of the zone */
    size_t attr_off;                      /* its attributes in attrs[] */
} owner_rec_t;

typedef struct { const char *tag; cidr_entry_t net; } range_t;
typedef struct { range_t *v; size_t n, cap, at; } ranges_t;

struct krs_image_s {
    const zone_image_t *img;
    krs_image_opts_t o;
    krs_rc_t rc;
    const char *why;
    krs_kind_t phase;                     /* the kind that is given out next */
    bool done;
    uint8_t apex[256];
    uint16_t apex_len;
    tinydns_location_entry_t *loc;        /* sorted, each network once */
    size_t n_loc, at_loc;
    ranges_t range[2];
    /* the records of the owner at canon_at - 1 */
    uint32_t canon_at;
    owner_rec_t *rec;
    size_t n_rec, at_rec, cap_rec;
    uint8_t *attrs;
    size_t cap_attrs;
    uint64_t *order;
    size_t cap_order;
    uint64_t n_records;
};

static krs_rc_t fail(krs_image_t *s, krs_rc_t rc, const char *why) {
    s->why = why;
    return s->rc = rc;
}
static krs_rc_t oom(krs_image_t *s) { return fail(s, KRS_E_INTERNAL, "out of memory"); }

/* ---- the tables ---- */

typedef struct { tinydns_location_entry_t e; uint32_t seq; } loc_seq_t;

static int loc_key_cmp(const tinydns_location_entry_t *a, const tinydns_location_entry_t *b) {
    if (a->prefix_bits != b->prefix_bits) return a->prefix_bits < b->prefix_bits ? -1 : 1;
    return memcmp(a->prefix, b->prefix, 4);
}

static int loc_seq_cmp(const void *pa, const void *pb) {
    const loc_seq_t *a = pa, *b = pb;
    const int c = loc_key_cmp(&a->e, &b->e);
    return c != 0 ? c : a->seq < b->seq ? -1 : 1;
}

/* the longest prefix wins, and the first definition of two of one network (tinydns_resolve_client_location()): sorted, the first one kept */
static krs_rc_t load_locations(krs_image_t *s) {
    int n = 0;
    const tinydns_location_entry_t *v = zone_image_locations(s->img, &n);
    if (n <= 0) return KRS_OK;
    loc_seq_t *t = krs_calloc((size_t)n, sizeof(*t));
    s->loc = krs_calloc((size_t)n, sizeof(*s->loc));
    if (!t || !s->loc) {
        free(t);
        return oom(s);
    }
    for (int i = 0; i < n; i++) {
        tinydns_location_entry_t *e = &t[i].e;
        *e = v[i];
        t[i].seq = (uint32_t)i;
        if (e->prefix_bits > 32) e->prefix_bits = 32;      /* (what the server makes of a definition that a transfer brought) */
        for (unsigned k = 0; k < 4; k++) e->prefix[k] &= (uint8_t)~(e->prefix_bits >= 8 * (k + 1) ? 0 : 0xFFu >> (e->prefix_bits > 8 * k ? e->prefix_bits - 8 * k : 0));
    }
    qsort(t, (size_t)n, sizeof(*t), loc_seq_cmp);
    for (int i = 0; i < n; i++)
        if (i == 0 || loc_key_cmp(&t[i - 1].e, &t[i].e) != 0) s->loc[s->n_loc++] = t[i].e;
    free(t);
    return KRS_OK;
}

static krs_rc_t add_range(krs_image_t *s, ranges_t *r, const char *tag, const cidr_entry_t *net) {
    if (!tag || !net->valid) return fail(s, KRS_E_MALFORMED, "a tag definition with an entry that is no address");
    range_t *v = krs_grow(r->v, &r->cap, r->n + 1, sizeof(*v));
    if (!v) return oom(s);
    r->v = v;
    v[r->n++] = (range_t){ tag, *net };
    return KRS_OK;
}

/* The definitions of the configuration, for a zone that has none of the kind itself (4.4): what decides which records a client of this zone gets. */
static krs_rc_t load_conf_ranges(krs_image_t *s, int kind) {
    zone_tag_range_t *v;
    size_t n;
    if (!s->o.conf_tags[kind]) return KRS_OK;
    if (zone_image_tag_ranges(s->img, kind, s->o.conf_tags[kind], s->o.conf_tag_count[kind], &v, &n) < 0) return oom(s);
    for (size_t i = 0; i < n && s->rc == KRS_OK; i++) (void)add_range(s, &s->range[kind], v[i].def->tag, &v[i].cidr->parsed);
    free(v);
    return s->rc;
}

static krs_rc_t load_ranges(krs_image_t *s, int kind) {
    zone_image_tags_t it;
    zone_image_tag_t t;
    zone_image_tags_open(s->img, kind, &it);
    if (it.left == 0) return load_conf_ranges(s, kind);
    while (zone_image_tags_next(&it, &t)) {
        const char *text;
        cidr_entry_t net;
        while (zone_image_tag_next_cidr(&t, &text, &net))
            if (add_range(s, &s->range[kind], t.tag, &net) != KRS_OK) return s->rc;
    }
    return KRS_OK;
}

/* the trusted resolvers of the zone data are a part of the settings text (4.2): the caller has put them there */
static bool settings_have_trusted(const krs_image_opts_t *o) {
    static const char stmt[] = "ecs-trusted-resolvers {";
    for (size_t i = 0; i + sizeof(stmt) - 1 <= o->settings_len; i++)
        if ((i == 0 || o->settings[i - 1] == '\n') && memcmp(o->settings + i, stmt, sizeof(stmt) - 1) == 0) return true;
    return false;
}

krs_image_t *krs_image_new(const zone_image_t *img, const krs_image_opts_t *opts) {
    krs_image_t *s = krs_calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->img = img;
    s->o = *opts;
    s->phase = KRS_ZONE;
    const long al = write_uncompressed_name_ext(s->apex, 0, sizeof(s->apex), opts->apex, true);
    s->apex_len = al > 0 ? (uint16_t)al : 0;
    int ntr = 0;
    (void)zone_image_ecs_trusted(img, &ntr);
    if (al <= 0) (void)fail(s, KRS_E_MALFORMED, "the zone name is not a domain name");
    else if (ntr > 0 && !settings_have_trusted(opts)) (void)fail(s, KRS_E_MALFORMED, "the settings do not have the ECS trusted resolvers of the zone");
    else if (load_locations(s) == KRS_OK && load_ranges(s, ZONE_IMAGE_TAGS_LOCATION) == KRS_OK) (void)load_ranges(s, ZONE_IMAGE_TAGS_ECS);
    return s;
}

void krs_image_free(krs_image_t *s) {
    if (!s) return;
    free(s->loc);
    free(s->range[0].v);
    free(s->range[1].v);
    free(s->rec);
    free(s->attrs);
    free(s->order);
    free(s);
}

const char *krs_image_why(const krs_image_t *s) { return s->why ? s->why : ""; }

/* ---- the records of one owner ---- */

static int owner_rec_cmp(const void *pa, const void *pb) {
    const owner_rec_t *a = pa, *b = pb;
    const int c = krs_rec_cmp(&a->r, &b->r);
    return c != 0 ? c : a->seq < b->seq ? -1 : 1;
}

static int u64_cmp(const void *pa, const void *pb) {
    const uint64_t a = *(const uint64_t *)pa, b = *(const uint64_t *)pb;
    return a < b ? -1 : a > b;
}

/* the attributes of an RR without its place, at out (KRS_ATTR_MAX octets); 0: a tag that is too long */
static size_t rr_attrs(const zone_image_t *img, const zone_image_ext_t *e, uint8_t *out) {
    krs_attrs_t a = { 0 };
    if (e) {
        a.loc_tag = zone_image_str(img, e->loc_tag_off);
        a.ecs_tag = zone_image_str(img, e->ecs_tag_off);
        const size_t ll = a.loc_tag ? strlen(a.loc_tag) : 0, el = a.ecs_tag ? strlen(a.ecs_tag) : 0;
        if (ll > KRS_TAG_MAX || el > KRS_TAG_MAX) return 0;
        a.loc_tag_len = (uint8_t)ll;
        a.ecs_tag_len = (uint8_t)el;
        memcpy(a.location, e->loc, 2);
        a.time = e->ttd;
        a.flags = (uint8_t)((a.loc_tag ? KRS_A_LOC_TAG : 0) | (a.ecs_tag ? KRS_A_ECS_TAG : 0) | (e->loc[0] || e->loc[1] ? KRS_A_LOCATION : 0) |
                            (e->ttd ? KRS_A_TIME | (e->flags & ZONE_IMAGE_EXT_COUNTDOWN ? KRS_A_COUNTDOWN : 0) : 0));
    }
    return krs_attrs_encode(&a, out);
}

/* the places of the records of an ordered owner (4.8): their rank in the order of the zone */
static krs_rc_t set_places(krs_image_t *s) {
    if (s->n_rec > KRS_PLACE_MAX) return fail(s, KRS_E_LIMIT, "more than 65536 records at an owner whose records have an order");
    uint64_t *v = krs_grow(s->order, &s->cap_order, s->n_rec, sizeof(*v));
    if (!v) return oom(s);
    s->order = v;
    for (size_t i = 0; i < s->n_rec; i++) v[i] = (uint64_t)s->rec[i].seq << 32 | i;
    qsort(v, s->n_rec, sizeof(*v), u64_cmp);
    for (size_t place = 0; place < s->n_rec; place++) {
        owner_rec_t *r = &s->rec[v[place] & 0xFFFFFFFFu];
        uint8_t *a = s->attrs + r->attr_off;      /* (two octets are free behind it) */
        a[0] |= KRS_A_PLACE;
        a[r->r.attrs_len++] = (uint8_t)(place >> 8);
        a[r->r.attrs_len++] = (uint8_t)place;
    }
    return KRS_OK;
}

static krs_rc_t load_owner(krs_image_t *s, uint32_t name_id) {
    const zone_image_t *img = s->img;
    const zone_image_name_t *nm = &zone_image_names(img)[name_id];
    const uint32_t first = nm->first_rr, n = zone_image_name_rr_count(img, name_id);
    s->n_rec = s->at_rec = 0;
    owner_rec_t *v = krs_grow(s->rec, &s->cap_rec, n, sizeof(*v));
    if (!v) return oom(s);
    s->rec = v;
    size_t used = 0;
    krs_owner_t own = { 0 };
    for (uint32_t k = 0; k < n; k++) {
        const zone_image_rr_t *rr = &zone_image_rrs(img)[first + k];
        const zone_image_ext_t *e = zone_image_rr_ext(img, first + k);
        const uint8_t *w = zone_image_bytes(img, e && e->alt_text_off ? e->alt_wire_off : nm->wire_off);
        const size_t wl = w ? zone_canon_wire_name_len(w, 255) : 0;
        if (wl == 0) return fail(s, KRS_E_MALFORMED, "an owner name that has no wire form");
        uint8_t *a = krs_grow(s->attrs, &s->cap_attrs, used + KRS_ATTR_MAX, 1);
        if (!a) return oom(s);
        s->attrs = a;
        const size_t al = rr_attrs(img, e, a + used);
        if (al == 0) return fail(s, KRS_E_MALFORMED, "a tag of more than 63 octets");
        v[k] = (owner_rec_t){ { w, zone_image_bytes(img, rr->rdata_off), NULL, rr->ttl, (uint16_t)wl, rr->type, rr->class_val, rr->rdata_len, (uint16_t)al }, k, used };
        used += al + 2;                               /* room for the place */
    }
    for (uint32_t k = 0; k < n; k++) v[k].r.attrs = s->attrs + v[k].attr_off;      /* (the buffer does not move any more) */
    if (n > 1) qsort(v, n, sizeof(*v), owner_rec_cmp);
    for (uint32_t k = 0; k < n; k++) {
        if (s->n_rec && krs_rec_cmp(&v[s->n_rec - 1].r, &v[k].r) == 0) continue;      /* the same record again (RFC 2181 section 5): the first one of the zone stays */
        krs_owner_add(&own, v[k].r.type);
        v[s->n_rec++] = v[k];
    }
    return krs_owner_ordered(&own) ? set_places(s) : KRS_OK;
}

/* ---- the source ---- */

krs_rc_t krs_image_next(krs_image_t *s, krs_item_t *it) {
    if (s->rc != KRS_OK) return s->rc;
    if (s->done) return KRS_DONE;
    memset(it, 0, sizeof(*it));
    for (;; s->phase++) {
        it->kind = s->phase;
        switch (s->phase) {
        case KRS_ZONE:
            it->u.zone.apex = s->apex;
            it->u.zone.apex_len = s->apex_len;
            s->phase++;
            return KRS_OK;
        case KRS_SETTINGS:
            if (!s->o.settings || s->o.settings_len == 0) continue;
            if (s->o.settings_len > KARIDNS_SETTINGS_MAX) return fail(s, KRS_E_LIMIT, "settings of more than 32768 octets");
            it->u.settings.text = s->o.settings;
            it->u.settings.len = (uint32_t)s->o.settings_len;
            s->phase++;
            return KRS_OK;
        case KRS_LOCATION: {
            if (s->at_loc == s->n_loc) continue;
            const tinydns_location_entry_t *l = &s->loc[s->at_loc++];
            memcpy(it->u.location.code, l->code, 2);
            it->u.location.bits = l->prefix_bits;
            memcpy(it->u.location.net, l->prefix, 4);
            return KRS_OK;
        }
        case KRS_LOC_TAG:
        case KRS_ECS_TAG: {
            ranges_t *r = &s->range[s->phase == KRS_ECS_TAG];
            if (r->at == r->n) continue;
            const range_t *g = &r->v[r->at++];
            const size_t tl = strlen(g->tag);
            if (tl > KRS_TAG_MAX) return fail(s, KRS_E_MALFORMED, "a tag of more than 63 octets");
            it->u.range.tag = g->tag;
            it->u.range.tag_len = (uint8_t)tl;
            if (g->net.is_any) return KRS_OK;
            it->u.range.family = g->net.family == AF_INET ? 1 : 2;
            it->u.range.bits = g->net.prefix;
            for (size_t i = 0; i < (g->net.family == AF_INET ? 4u : 16u); i++) it->u.range.addr[i] = g->net.addr[i] & g->net.mask[i];
            return KRS_OK;
        }
        case KRS_RECORD:
            if (s->at_rec == s->n_rec) {
                if (s->canon_at == zone_image_canon_count(s->img)) continue;
                if (load_owner(s, zone_image_canon_name(s->img, s->canon_at++)) != KRS_OK) return s->rc;
            }
            it->u.rec = s->rec[s->at_rec++].r;
            s->n_records++;
            return KRS_OK;
        default:                                      /* KRS_END */
            it->u.end.records = s->n_records;
            s->done = true;
            return KRS_OK;
        }
    }
}

static krs_rc_t image_src_next(void *ud, krs_item_t *it) { return krs_image_next(ud, it); }
static const char *image_src_why(const void *ud) { return krs_image_why(ud); }
krs_src_t krs_image_src(krs_image_t *s) { return (krs_src_t){ image_src_next, image_src_why, s }; }

krs_rc_t krs_image_id(const zone_image_t *img, const krs_image_opts_t *opts, uint8_t id[KRS_ID_LEN], uint64_t *size, const char **why) {
    krs_rc_t rc = KRS_E_INTERNAL;
    *why = "out of memory";
    krs_image_t *s = krs_image_new(img, opts);
    krs_writer_t *w = krs_writer_new(false, NULL, NULL);
    if (s && w) {
        krs_src_t src = krs_image_src(s);
        rc = krs_copy(&src, w, id, size, why);
    }
    krs_writer_free(w);
    krs_image_free(s);
    return rc;
}
