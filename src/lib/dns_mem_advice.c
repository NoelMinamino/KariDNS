/*
 * dns_mem_advice.c - the memory a database needs and what to say about memory-limit (see dns_mem_advice.h).
 *
 * How the constants were found (W9, docs/karidns.md "Memory by number of zones" and "With memory-limit"; one host, one data set):
 *   counted bytes of a zone in memory  = the `resident` bytes of the cache line divided by the zones in memory: 2,286 B (100k small zones, all in
 *     memory), 2,308 B (1M, 432,041 in memory), 11,264 B and 11,253 B (100k medium zones, 90,388 and 21,432 in memory).  Small zones have 11 records,
 *     medium ones 98: (11,260 - 2,300) / 87 = 103 B a record, 2,300 - 11 x 103 = 1,170 B a zone.
 *   Backend, every zone in memory (no limit) = 2,461 MB at 1M small zones, 1,232 MB at 100k medium ones, 36 MB at 100 zones: (2,544 B a small zone,
 *     12,552 B a medium one) = 1,280 B a zone + 115 B a record, on 35 MB.
 *   Backend with a limit = 70 MB + 0.45 KB x zones + resident (the formula of the manual, within -4% .. +9% of eight points).
 *   Loader = 54 MB / 213 MB (100k / 1M zones, no limit), 635 MB at 1M with a limit (it holds the summaries): 30 MB + 0.18 KB or 0.6 KB a zone.
 * The estimate is within the same 10% as the manual's formula; it errs towards too much (the Backend's entry is counted once in the directory and once
 * in the zone's bytes), which is the safe side for a size to buy memory by.
 */
#include "dns_mem_advice.h"
#include "dns_utils.h"
#include "dns_said_once.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#if defined(__FreeBSD__)
#include <sys/types.h>
#include <sys/sysctl.h>
#endif

uint64_t ma_default_limit(uint64_t ram) {
    if (ram == 0) ram = MA_DEFAULT_RAM_UNKNOWN;
    uint64_t v = ram > MA_DEFAULT_RESERVE ? (ram - MA_DEFAULT_RESERVE) / 2 : 0;
    v &= ~((1ull << 20) - 1);                                  /* (a MiB multiple: the value prints as memory-limit accepts it) */
    return v < MA_DEFAULT_MIN ? MA_DEFAULT_MIN : v;
}

uint64_t ma_effective_limit(uint64_t configured, bool unlimited, bool store, uint64_t ram, bool *is_default) {
    if (is_default) *is_default = false;
    if (configured) return configured;
    if (unlimited || !store) return 0;
    if (is_default) *is_default = true;
    return ma_default_limit(ram);
}

void ma_limit_resolve(uint64_t configured, bool unlimited, bool is_auto, uint32_t pct, bool store, uint64_t ram, ma_limit_t *o) {
    memset(o, 0, sizeof(*o));
    if (configured || unlimited || (!is_auto && !pct)) {
        o->limit = ma_effective_limit(configured, unlimited, store, ram, &o->is_default);
        return;
    }
    if (is_auto) {
        o->is_auto = true;
        o->limit = ma_default_limit(ram);
        return;
    }
    o->pct = pct > 100 ? 100 : pct;                                    /* (the parser takes 1..100) */
    const uint64_t r = ram ? ram : MA_DEFAULT_RAM_UNKNOWN;
    uint64_t v = r / 100 * o->pct + r % 100 * o->pct / 100;            /* (no overflow for any RAM) */
    v &= ~((1ull << 20) - 1);
    o->share = v;
    if (v < MA_DEFAULT_MIN) {
        v = MA_DEFAULT_MIN;
        o->raised = true;
    }
    if (v > (1ull << 40)) v = 1ull << 40;                              /* (KARIDNS_DB_MEMORY_LIMIT_MAX) */
    o->limit = v;
}

size_t ma_text_limit(char *buf, size_t n, const ma_limit_t *l, uint64_t ram) {
    if (l->is_default) return ma_text_default(buf, n, l->limit, ram);
    char lim[32], r[32], res[32], mn[32], sh[32];
    ma_fmt_limit(lim, sizeof(lim), l->limit);
    ma_fmt_limit(mn, sizeof(mn), MA_DEFAULT_MIN);
    ma_fmt_size(r, sizeof(r), ram ? ram : MA_DEFAULT_RAM_UNKNOWN);
    ma_fmt_size(res, sizeof(res), MA_DEFAULT_RESERVE);
    const char *assumed = ram ? "" : " (the RAM is not known: 1 GB is assumed)";
    int w;
    if (l->is_auto)
        w = snprintf(buf, n, "memory-limit auto: %s is used (half of the %s of RAM above %s, at least %s)%s", lim, r, res, mn, assumed);
    else if (l->pct && l->raised) {
        ma_fmt_limit(sh, sizeof(sh), l->share);
        w = snprintf(buf, n, "memory-limit %u%%: %u%% of the %s of RAM is %s, below the minimum of %s: %s is used%s", l->pct, l->pct, r, sh, mn, lim, assumed);
    } else if (l->pct)
        w = snprintf(buf, n, "memory-limit %u%%: %s is used (%u%% of the %s of RAM)%s", l->pct, lim, l->pct, r, assumed);
    else {
        if (n) buf[0] = '\0';
        return 0;
    }
    return snprintf_len(w, n);
}

uint64_t ma_host_ram(void) {
#if defined(KARIDNS_TEST_EVICT) || defined(KARIDNS_UNIT_TEST) || defined(KARIDNS_DIAG_CODELOG)
    /* test switch (tests/run_db_memdefault_test.sh, run_karicheck_codes_test.sh): the RAM, in bytes.  The test builds only (karidns-evict, the instrumented
     * binaries of `make coverage`, karicheck-codelog, the unit tests): a shipped binary never takes its RAM from the environment.  Digits only, 16 MiB .. 1 PiB;
     * anything else is ignored and the host is asked (re-audit L-1) */
    const char *t = getenv("KARIDNS_TEST_PHYSMEM");
    if (t && *t) {
        char *end = NULL;
        unsigned long long v = (*t >= '0' && *t <= '9') ? strtoull(t, &end, 10) : 0;
        if (end && *end == '\0' && v >= (16ull << 20) && v <= (1ull << 50)) return (uint64_t)v;
    }
#endif
#if defined(__FreeBSD__)
    uint64_t v = 0;
    size_t l = sizeof(v);
    if (sysctlbyname("hw.physmem", &v, &l, NULL, 0) == 0 && (l == 4 || l == 8)) return v;     /* (a 32-bit host answers 4 bytes: the low ones of v, which starts at 0) */
#endif
    return 0;
}

size_t ma_text_default(char *buf, size_t n, uint64_t limit, uint64_t ram) {
    char lim[32], r[32], res[32], mn[32];
    ma_fmt_limit(lim, sizeof(lim), limit);
    ma_fmt_limit(mn, sizeof(mn), MA_DEFAULT_MIN);
    ma_fmt_size(r, sizeof(r), ram);
    ma_fmt_size(res, sizeof(res), MA_DEFAULT_RESERVE);
    int w;
    if (ram)
        w = snprintf(buf, n, "memory-limit is not set: %s is used (the default: half of the %s of RAM above %s, at least %s); set memory-limit to change it, "
                             "or `memory-limit unlimited;` to keep every database zone in memory", lim, r, res, mn);
    else
        w = snprintf(buf, n, "memory-limit is not set and the RAM is not known: %s is used (the default for 1 GB of RAM); set memory-limit to change it, "
                             "or `memory-limit unlimited;` to keep every database zone in memory", lim);
    return snprintf_len(w, n);
}

static uint64_t round_up(uint64_t v, uint64_t m) {
    uint64_t r = v / m * m;
    if (r < v) r += m;
    return r < m ? m : r;
}

/* 0.7.x (audit L18): the page cache the store needs in MAP mode (dns_mem_advice.h, MA_STORE_IMAGE_HDR): with queries for every zone the whole store beside the system, the loader and the
 * Backend's heap at the limit; ram_fit_zones is how many zones can be in memory and asked for at once when they are spread over the store: each costs its heap and about a page (its image
 * rounded up to pages), whatever memory-limit is (the limit only decides whether a zone that is asked for stays attached or is attached again from those same pages). */
static void ram_need(ma_est_t *e, bool map, uint64_t mimg) {
    if (!map || !e->ram || !e->zones) return;
    const uint64_t heap = e->limit ? e->backend_limit : e->backend_all, loader = e->limit ? e->loader_limit : e->loader_all;
    e->system = MA_SYS_FIXED + e->ram / MA_SYS_DIV;
    e->store_pages = e->tables + e->zones * (mimg + MA_STORE_IMAGE_HDR);
    e->ram_need = e->system + loader + heap + e->store_pages;
    e->ram_short = e->ram_need > e->ram;
    e->ram_fit_zones = e->zones;
    if (e->ram_short) {
        /* each zone its heap and its image's pages; the tables either whole (they fit: every lookup reads them), or, for a store whose tables alone are larger than what is left, the
         * pages of the zone's records in zt and zc (two more pages a zone; the store deactivates the rest, store-table-memory) */
        const uint64_t base = e->system + loader + MA_FIXED_LIMIT, per = MA_MAP_HEAP_ZONE + round_up(mimg + MA_STORE_IMAGE_HDR, MA_PAGE) + (MA_HOT_ZONE_PAGES - 1) * MA_PAGE;
        const uint64_t k1 = e->ram > base + e->tables ? (e->ram - base - e->tables) / per : 0;
        const uint64_t k2 = e->ram > base ? (e->ram - base) / (per + 2 * MA_PAGE) : 0;
        const uint64_t k = k1 > k2 ? k1 : k2;
        e->ram_fit_zones = k < e->zones ? k : e->zones;
    }
    e->ram_fit_pct = (uint32_t)(e->ram_fit_zones * 100 / e->zones);
    e->ram_need_all = e->system + e->loader_all + e->backend_all + e->store_pages;
    e->ram_limit = (e->ram_fit_zones * e->avg_zone / MA_HIGH_MARK_PCT * 100 + e->tables_charged) / MA_ROUND * MA_ROUND;
    if (e->ram_limit < MA_DEFAULT_MIN) e->ram_limit = MA_DEFAULT_MIN;
}

void ma_estimate(const ma_in_t *in, ma_est_t *e) {
    memset(e, 0, sizeof(*e));
    e->zones = in->zones;
    e->limit = in->limit;
    e->limit_default = in->limit && in->limit_default;
    e->limit_auto = in->limit && in->limit_auto;
    e->limit_pct = in->limit ? in->limit_pct : 0;
    e->ram = in->ram;
    const bool st = in->store_mode != MA_STORE_NONE;
    uint64_t avg_image = 0;                                    /* the store knows it (stored images / stored bytes) */
    if (in->have_records) {
        e->basis = MA_BASIS_RECORDS;
        e->records = in->records;
        e->counted_all = in->zones * MA_ZONE_BASE + in->records * MA_RECORD;
    } else if (st && in->stored_zones > 0 && in->stored_image_bytes > 0 && (in->stored_zones >= MA_SAMPLE_ZONES || in->stored_zones >= in->zones)) {
        /* the store counts its images: a zone's size is measured, whether or not the zone is in memory (the zones in memory are the busy ones; the store has every zone it has stored) */
        e->basis = MA_BASIS_STORE;
        avg_image = in->stored_image_bytes / in->stored_zones;
        e->counted_all = in->zones * (MA_ZONE_BASE + avg_image);
        e->records = in->zones * avg_image / MA_RECORD;
    } else if (in->zones > 0 && in->resident_zones > 0 && in->resident_bytes > 0 && (in->resident_zones >= MA_SAMPLE_ZONES || in->resident_zones >= in->zones)) {
        /* the zones that are in memory say how big a zone is: the zones asked for are the busy ones, so this can err on either side; the average is
         * not trusted from fewer than MA_SAMPLE_ZONES zones, unless they are all of them */
        e->basis = MA_BASIS_RESIDENT;
        uint64_t avg = in->resident_bytes / in->resident_zones;
        e->counted_all = avg * in->zones;
        e->records = avg > MA_ZONE_BASE ? (avg - MA_ZONE_BASE) * in->zones / MA_RECORD : 0;
    } else {
        e->basis = MA_BASIS_ASSUMED;
        e->records = in->zones * MA_ASSUMED_RECORDS;
        e->counted_all = in->zones * MA_ZONE_BASE + e->records * MA_RECORD;
    }
    /* MAP mode (0.7.x, audit L18): a zone in memory counts its image (mapped: page cache) and MA_MAP_ZONE_BASE, and costs MA_MAP_HEAP_ZONE of heap.  The image: what the store says; from
     * the records, MA_STORE_IMAGE_PCT of what the zone counts in the heap; from the zones in memory (they are counted as MAP zones already), their average less the base. */
    const bool map = st && in->store_mode == MA_STORE_MAP;
    uint64_t mimg = 0;
    if (map && in->zones) {
        if (e->basis == MA_BASIS_STORE) mimg = avg_image;
        else if (e->basis == MA_BASIS_RESIDENT) mimg = e->counted_all / in->zones > MA_MAP_ZONE_BASE ? e->counted_all / in->zones - MA_MAP_ZONE_BASE : 0;
        else mimg = e->counted_all / in->zones / 100 * MA_STORE_IMAGE_PCT;
        if (e->basis != MA_BASIS_RESIDENT) e->counted_all = in->zones * (MA_MAP_ZONE_BASE + mimg);
    }
    e->avg_zone = in->zones ? e->counted_all / in->zones : 0;
    /* With the store (0.7): the directory is the store's tables, file pages and not heap; the loader holds no table of the zones; and in MAP mode the image of a zone in memory is a file page
     * too, so the Backend's heap is MA_MAP_HEAP_ZONE for each zone in memory */
    const uint64_t img_all = in->zones * mimg;
    e->copy_mode = in->store_mode == MA_STORE_COPY;
    e->directory = st ? 0 : in->zones * MA_DIR_PER_ZONE;
    e->tables = st ? in->zones * MA_STORE_TABLE_PER_ZONE : 0;
    {   /* (0.7.x: memory-limit counts the private pages of the tables, at most store.tables.private_max: a 32nd of the RAM, 64 MiB .. 1 GiB) */
        uint64_t pm = in->tables_private_max;
        if (!pm && in->ram) {
            pm = in->ram / 32;
            pm = pm < MA_PRIV_MAX_MIN ? MA_PRIV_MAX_MIN : pm > MA_PRIV_MAX_MAX ? MA_PRIV_MAX_MAX : pm;
        }
        e->tables_charged = pm && pm < e->tables ? pm : e->tables;
    }
    e->mapped = st ? e->tables + img_all : 0;
    e->backend_all = map ? MA_FIXED_ALL + in->zones * MA_MAP_HEAP_ZONE : st ? MA_FIXED_ALL + e->counted_all : MA_FIXED_ALL + in->zones * MA_RSS_ZONE_BASE + e->records * MA_RSS_RECORD;
    e->loader_all = st ? MA_LOADER_STORE : MA_LOADER_FIXED + in->zones * MA_LOADER_ZONE_ALL;
    /* (0.7: the store's tables are private memory once written, and memory-limit counts them before the zones: the limit that keeps every zone is that much higher) */
    e->recommended = round_up((e->counted_all + e->tables_charged) / 100 * MA_HEADROOM_PCT, MA_ROUND);
    e->working_min = round_up(e->counted_all / MA_HIGH_MARK_PCT * MA_WORKING_PCT + e->tables_charged, MA_ROUND);
    uint64_t need_zones = (in->fetch_conc > MA_MIN_FETCH_ZONES ? in->fetch_conc : MA_MIN_FETCH_ZONES) * MA_FETCH_FACTOR;
    e->fit_zones = (uint32_t)need_zones;
    e->fit_min = need_zones * e->avg_zone / MA_HIGH_MARK_PCT * 100;
    e->fit_pct = 100;
    if (in->limit == 0 || in->zones == 0) {
        ram_need(e, map, mimg);
        return;
    }
    const uint64_t lim_zones = in->limit - in->limit / 10 > e->tables_charged ? in->limit - e->tables_charged : in->limit / 10;     /* (what the zones get: cache_lim_eff()) */
    uint64_t fit = lim_zones / 100 * MA_HIGH_MARK_PCT;
    e->fit_pct = e->counted_all == 0 || fit >= e->counted_all ? 100 : (uint32_t)(fit * 100 / e->counted_all);
    const uint64_t kept = fit < e->counted_all ? fit : e->counted_all;
    const uint64_t kept_zones = e->avg_zone ? kept / e->avg_zone : 0;
    const uint64_t kept_img = kept_zones * mimg;
    e->backend_limit = map ? MA_FIXED_LIMIT + kept_zones * MA_MAP_HEAP_ZONE : MA_FIXED_LIMIT + e->directory + kept;
    if (e->fit_pct >= 100) e->backend_limit = e->backend_all;  /* (every zone fits: the Backend is the one without a limit; measured 0.7.x on a 1 vCPU / 1 GB VM, 1000 zones: 35-37 MB with and without, not 70 MB + the zones) */
    e->loader_limit = st ? MA_LOADER_STORE : MA_LOADER_FIXED + in->zones * MA_LOADER_ZONE_LIM;
    if (st) e->mapped = e->tables + kept_img;
    ram_need(e, map, mimg);
    if (e->fit_pct >= 100) e->level = MA_LEVEL_INFO;
    else if (fit < need_zones * e->avg_zone) e->level = MA_LEVEL_ERROR;
    else if (e->fit_pct < MA_WORKING_PCT) e->level = MA_LEVEL_WARNING;
    else e->level = MA_LEVEL_NOTICE;
}

const char *ma_level_name(int level) {
    return level == MA_LEVEL_NOTICE ? "notice" : level == MA_LEVEL_WARNING ? "warning" : level == MA_LEVEL_ERROR ? "error" : "ok";
}

size_t ma_fmt_limit(char *buf, size_t n, uint64_t bytes) {
    int w;
    if (bytes >= (1ull << 30) && bytes % (1ull << 30) == 0) w = snprintf(buf, n, "%" PRIu64 "G", bytes >> 30);
    else if (bytes % (1ull << 20) == 0) w = snprintf(buf, n, "%" PRIu64 "M", bytes >> 20);
    else w = snprintf(buf, n, "%" PRIu64 "K", (uint64_t)((bytes + 1023) >> 10));
    return snprintf_len(w, n);
}

size_t ma_fmt_size(char *buf, size_t n, uint64_t bytes) {
    int w;
    if (bytes >= (1ull << 30)) {
        uint64_t t = (uint64_t)(bytes * 10 / (1ull << 30));
        w = snprintf(buf, n, "%" PRIu64 ".%" PRIu64 " GB", t / 10, t % 10);
    } else if (bytes >= (1ull << 20)) {
        w = snprintf(buf, n, "%" PRIu64 " MB", (uint64_t)((bytes + (1ull << 19)) >> 20));
    } else if (bytes >= 1024) {
        w = snprintf(buf, n, "%" PRIu64 " KB", (bytes + 512) >> 10);
    } else {
        w = snprintf(buf, n, "%" PRIu64 " B", bytes);
    }
    return snprintf_len(w, n);
}

static const char *basis_text(const ma_est_t *e, char *b, size_t n) {
    if (e->basis == MA_BASIS_RECORDS) snprintf(b, n, "%" PRIu64 " records counted in the database", e->records);
    else if (e->basis == MA_BASIS_RESIDENT) snprintf(b, n, "%" PRIu64 " B a zone on average, from the zones in memory", e->avg_zone);
    else if (e->basis == MA_BASIS_STORE) snprintf(b, n, "%" PRIu64 " B a zone on average, from the images in the store", e->avg_zone);
    else snprintf(b, n, "assumed %d records a zone: the zones in memory are too few to tell", MA_ASSUMED_RECORDS);
    return b;
}

/* the limit in force as the texts name it: "384M", or "384M (the default from 1.0 GB of RAM)" when memory-limit was not written */
static const char *lim_text(char *b, size_t n, const ma_est_t *e) {
    char v[32], r[32];
    ma_fmt_limit(v, sizeof(v), e->limit);
    ma_fmt_size(r, sizeof(r), e->ram);
    const char *form = e->limit_default ? "the default" : e->limit_auto ? "auto" : NULL;
    if (e->limit_pct && e->ram) snprintf(b, n, "%s (%u%% of %s of RAM)", v, e->limit_pct, r);           /* (0.7.x: memory-limit <N>%) */
    else if (e->limit_pct) snprintf(b, n, "%s (%u%%)", v, e->limit_pct);
    else if (!form) snprintf(b, n, "%s", v);
    else if (e->ram) snprintf(b, n, "%s (%s from %s of RAM)", v, form, r);
    else snprintf(b, n, "%s (%s)", v, form);
    return b;
}

size_t ma_text_estimate(char *buf, size_t n, const ma_est_t *e) {
    char basis[120], data[32], be[32], ld[32], dir[32], lim[80], rec[32], bl[32], ll[32];
    ma_fmt_size(data, sizeof(data), e->counted_all);
    ma_fmt_size(be, sizeof(be), e->backend_all);
    ma_fmt_size(ld, sizeof(ld), e->loader_all);
    ma_fmt_size(dir, sizeof(dir), e->directory);
    ma_fmt_limit(rec, sizeof(rec), e->recommended);
    int w;
    if (!e->limit) {
        w = snprintf(buf, n, "memory sizing: %" PRIu64 " zone(s) (%s); with every zone in memory (no memory-limit) the Backend needs about %s (the zone data %s, the directory %s, "
                             "fixed part 35 MB) and the loader about %s; a memory-limit of %s would keep every zone in memory",
                     e->zones, basis_text(e, basis, sizeof(basis)), be, data, dir, ld, rec);
    } else {
        lim_text(lim, sizeof(lim), e);
        ma_fmt_size(bl, sizeof(bl), e->backend_limit);
        ma_fmt_size(ll, sizeof(ll), e->loader_limit);
        w = snprintf(buf, n, "memory sizing: %" PRIu64 " zone(s) (%s); every zone in memory needs a memory-limit of %s (zone data %s) and the Backend about %s, the loader about %s; "
                             "memory-limit %s keeps %u%% of the zones in memory, the Backend then needs about %s (fixed part 70 MB, directory %s, zone data up to the limit) and the loader about %s",
                     e->zones, basis_text(e, basis, sizeof(basis)), rec, data, be, ld, lim, e->fit_pct, bl, dir, ll);
    }
    return snprintf_len(w, n);
}

/* 0.7.x: a recommended memory-limit, "640M", and its share of the RAM when that is known and holds it, "640M or 63%" (memory-limit <N>% takes it; rounded up) */
static const char *rec_text(char *b, size_t n, uint64_t bytes, uint64_t ram) {
    char v[32];
    ma_fmt_limit(v, sizeof(v), bytes);
    const uint64_t k = ram >> 10;
    if (k && bytes <= ram) snprintf(b, n, "%s or %" PRIu64 "%%", v, ((bytes >> 10) * 100 + k - 1) / k);
    else snprintf(b, n, "%s", v);
    return b;
}

size_t ma_text_advice(char *buf, size_t n, const ma_est_t *e) {
    char lim[80], rec[32], wm[32], fm[32], data[32], av[32];
    if (e->level == MA_LEVEL_INFO || !e->limit) {
        if (n) buf[0] = '\0';
        return 0;
    }
    lim_text(lim, sizeof(lim), e);
    rec_text(rec, sizeof(rec), e->recommended, e->ram);
    ma_fmt_limit(wm, sizeof(wm), e->working_min);
    ma_fmt_size(fm, sizeof(fm), e->fit_min);
    ma_fmt_size(av, sizeof(av), e->avg_zone);
    ma_fmt_size(data, sizeof(data), e->counted_all);
    int w;
    if (e->level == MA_LEVEL_ERROR)
        w = snprintf(buf, n, "memory-limit %s is too small: it cannot hold the zones of the reads that run at once (%u zones of about %s: %s), so nearly every query "
                             "for a database zone waits for a read of the database or is not answered (not-ready-answer); set memory-limit to at least %s, recommended %s (every zone in memory, %s of zone data)",
                     lim, e->fit_zones, av, fm, wm, rec, data);
    else if (e->level == MA_LEVEL_WARNING)
        w = snprintf(buf, n, "memory-limit %s keeps only %u%% of the %" PRIu64 " zones in memory (%s of zone data): unless the traffic is concentrated on a small part of them, most queries will "
                             "wait for a read of the database, and queries per second and latency suffer; set memory-limit to at least %s (half of the zones), recommended %s (every zone)",
                     lim, e->fit_pct, e->zones, data, wm, rec);
    else
        w = snprintf(buf, n, "memory-limit %s is below what every zone needs (%s of zone data): %u%% of the zones fit, and queries for the others wait for a read of the database; "
                             "recommended memory-limit %s (every zone in memory), at least %s keeps half of the zones",
                     lim, data, e->fit_pct, rec, wm);
    size_t l = snprintf_len(w, n);
    if (e->ram_short && l < n) {                                   /* audit L18: a limit above what the RAM holds pages for makes no more zones fast */
        char rl[32];
        ma_fmt_limit(rl, sizeof(rl), e->ram_limit);
        w = snprintf(buf + l, n - l, "; but the RAM of this host holds the store's pages of only about %" PRIu64 " zones in memory (%u%%, what memory-limit %s keeps): a higher memory-limit "
                                     "does not make more zones fast here, it takes page cache for heap (the next line says what the zone store needs)", e->ram_fit_zones, e->ram_fit_pct, rl);
        l += snprintf_len(w, n - l);
    }
    return l;
}

size_t ma_text_ram(char *buf, size_t n, const ma_est_t *e) {
    if (n) buf[0] = '\0';
    if (!e->ram_short) return 0;
    char need[32], all[32], ram[32], sp[32], tb[32], heap[32], sys[32], rl[32], lim[80];
    ma_fmt_size(need, sizeof(need), e->ram_need);
    ma_fmt_size(all, sizeof(all), e->ram_need_all);
    ma_fmt_size(ram, sizeof(ram), e->ram);
    ma_fmt_size(sp, sizeof(sp), e->store_pages);
    ma_fmt_size(tb, sizeof(tb), e->tables);
    ma_fmt_size(heap, sizeof(heap), e->limit ? e->backend_limit : e->backend_all);
    ma_fmt_size(sys, sizeof(sys), e->system);
    ma_fmt_limit(rl, sizeof(rl), e->ram_limit);
    if (e->limit) lim_text(lim, sizeof(lim), e);
    else snprintf(lim, sizeof(lim), "unlimited");
    int w = snprintf(buf, n, "the RAM is too small for the zone store: queries for every one of the %" PRIu64 " zones read about %s of the store's pages (tables %s, the rest images), which must stay in "
                             "the page cache beside the Backend's heap (%s at memory-limit %s), the loader and about %s for the system: about %s, more than the %s of RAM; this host holds the "
                             "pages of about %" PRIu64 " zones in memory (%u%%; memory-limit %s keeps that many) when the queries are spread over the store, so traffic over more zones reads the "
                             "store from the disk again and again (page-ins: answers late or lost); memory-limit does not bound these pages: plan about %s of RAM for every zone in memory, or keep the traffic on fewer zones",
                     e->zones, sp, tb, heap, lim, sys, need, ram, e->ram_fit_zones, e->ram_fit_pct, rl, all);
    return snprintf_len(w, n);
}

size_t ma_text_status(char *buf, size_t n, const ma_est_t *e) {
    char data[32], be[32], ld[32], rec[32], lim[80], wm[32], bl[32], ll[32], basis[120];
    ma_fmt_size(data, sizeof(data), e->counted_all);
    ma_fmt_size(be, sizeof(be), e->backend_all);
    ma_fmt_size(ld, sizeof(ld), e->loader_all);
    ma_fmt_limit(rec, sizeof(rec), e->recommended);
    ma_fmt_limit(wm, sizeof(wm), e->working_min);
    int w = snprintf(buf, n, "zones=%" PRIu64 " (%s) all_resident: zone_data=%s backend=%s loader=%s | ", e->zones, basis_text(e, basis, sizeof(basis)), data, be, ld);
    size_t l = snprintf_len(w, n);
    if (e->limit) {
        ma_fmt_limit(lim, sizeof(lim), e->limit);
        ma_fmt_size(bl, sizeof(bl), e->backend_limit);
        ma_fmt_size(ll, sizeof(ll), e->loader_limit);
        char form[16] = "";
        if (e->limit_default) snprintf(form, sizeof(form), " (default)");
        else if (e->limit_auto) snprintf(form, sizeof(form), " (auto)");
        else if (e->limit_pct) snprintf(form, sizeof(form), " (%u%%)", e->limit_pct);
        w = snprintf(buf + l, n - l, "memory-limit=%s%s fit=%u%% backend=%s loader=%s | recommended=%s (half of the zones: at least %s) | status=%s", lim, form, e->fit_pct, bl, ll, rec, wm,
                     ma_level_name(e->level));
    } else {
        w = snprintf(buf + l, n - l, "no memory-limit | recommended=%s | status=%s", rec, ma_level_name(e->level));
    }
    l += snprintf_len(w, n - l);
    if (e->ram_need && l < n) {                                    /* 0.7.x (audit L18): the page cache of the store (MAP mode, the RAM known) */
        char sp[32], need[32], ram[32];
        ma_fmt_size(sp, sizeof(sp), e->store_pages);
        ma_fmt_size(need, sizeof(need), e->ram_need);
        ma_fmt_size(ram, sizeof(ram), e->ram);
        w = snprintf(buf + l, n - l, " | ram: store_pages=%s need=%s of %s fit_zones=%" PRIu64 " (%u%%) status=%s", sp, need, ram, e->ram_fit_zones, e->ram_fit_pct, e->ram_short ? "short" : "ok");
        l += snprintf_len(w, n - l);
    }
    return l;
}

size_t ma_text_over_ram(char *buf, size_t n, const ma_est_t *e, bool store, bool loading) {
    if (n) buf[0] = '\0';
    if (store || e->limit || !e->ram || !e->zones) return 0;
    const uint64_t cap = loading ? e->ram / 4 * 3 : e->ram;           /* (while loading: a quarter of the RAM is left for the zones still to come, the loader and the system) */
    if (e->backend_all <= cap) return 0;
    char be[32], ram[32], data[32];
    ma_fmt_size(be, sizeof(be), e->backend_all);
    ma_fmt_size(ram, sizeof(ram), e->ram);
    ma_fmt_size(data, sizeof(data), e->counted_all);
    int w;
    if (loading)
        w = snprintf(buf, n, "without the zone store and without memory-limit every database zone is kept in memory: the load has %" PRIu64 " zone(s) in memory so far and the Backend "
                             "about %s (zone data %s) of the %s of RAM, and it goes on; when the RAM runs out the kernel kills the Backend and the server stops answering: give the database "
                             "block `store \"<directory>\";` (the zone store keeps the zones that are not asked for on disk) or set memory-limit",
                     e->zones, be, data, ram);
    else
        w = snprintf(buf, n, "without the zone store and without memory-limit every database zone is kept in memory: %" PRIu64 " zone(s) need a Backend of about %s (zone data %s), "
                             "more than the %s of RAM; the kernel kills the Backend when the RAM runs out and the server stops answering: give the database block "
                             "`store \"<directory>\";` (the zone store keeps the zones that are not asked for on disk) or set memory-limit",
                     e->zones, be, data, ram);
    return snprintf_len(w, n);
}

/* ---------------------------------------------------------------- ZFS */

void ma_arc_sum(uint64_t backend_heap, uint64_t arc_max, uint64_t loader, uint64_t ram, ma_arc_t *a) {
    memset(a, 0, sizeof(*a));
    a->backend = backend_heap;
    a->arc_max = arc_max;
    a->loader = loader;
    a->other = MA_ARC_OTHER;
    a->ram = ram;
    a->total = backend_heap + arc_max + loader + MA_ARC_OTHER;
    uint64_t rest = backend_heap + loader + MA_ARC_OTHER;
    a->arc_fit = ram > rest ? ram - rest : 0;
    if (!ram) return;
    a->pct = (uint32_t)(a->total * 100 / ram > 9999 ? 9999 : a->total * 100 / ram);
    a->level = a->total > ram ? MA_LEVEL_WARNING : a->pct > MA_ARC_NOTICE_PCT ? MA_LEVEL_NOTICE : MA_LEVEL_INFO;
}

size_t ma_text_arc(char *buf, size_t n, const ma_arc_t *a) {
    char be[32], arc[32], ld[32], ot[32], tot[32], ram[32], fit[32];
    ma_fmt_size(be, sizeof(be), a->backend);
    ma_fmt_size(arc, sizeof(arc), a->arc_max);
    ma_fmt_size(ld, sizeof(ld), a->loader);
    ma_fmt_size(ot, sizeof(ot), a->other);
    ma_fmt_size(tot, sizeof(tot), a->total);
    ma_fmt_size(ram, sizeof(ram), a->ram);
    ma_fmt_size(fit, sizeof(fit), a->arc_fit);
    int w = snprintf(buf, n, "memory on ZFS: Backend heap %s + ARC (vfs.zfs.arc.max) %s + loader %s + %s for the system = %s of the %s of RAM (%u%%)", be, arc, ld, ot, tot, ram, a->pct);
    size_t l = snprintf_len(w, n);
    if (a->level == MA_LEVEL_WARNING)
        w = snprintf(buf + l, n - l, "; that is more than the host has: under load the ARC and the heap compete and the system pages out or kills processes; lower vfs.zfs.arc.max to at most %s, or lower memory-limit", fit);
    else if (a->level == MA_LEVEL_NOTICE)
        w = snprintf(buf + l, n - l, "; little is left over: at most %s of ARC leaves the rest of the host its room", fit);
    else
        w = 0;
    return l + snprintf_len(w, n - l);
}

/* ---------------------------------------------------------------- at run time */

bool ma_rt_report_due(ma_rt_t *st, const ma_est_t *e, bool event) {
    bool due = event || !st->reported || e->limit != st->rep_limit || e->level != st->rep_level || e->basis != st->rep_basis;
    if (!due) {
        uint64_t d = e->zones > st->rep_zones ? e->zones - st->rep_zones : st->rep_zones - e->zones;
        due = d * 100 >= (st->rep_zones ? st->rep_zones : 1) * MA_RELOG_PCT;
    }
    if (due) {
        st->reported = true;
        st->rep_zones = e->zones;
        st->rep_limit = e->limit;
        st->rep_level = e->level;
        st->rep_basis = e->basis;
    }
    return due;
}

static uint64_t delta(uint64_t now, uint64_t before) { return now >= before ? now - before : 0; }

int ma_rt_tick(ma_rt_t *st, const ma_rt_in_t *in, const ma_est_t *e, char *buf, size_t n) {
    if (!st->have_prev || in->now_ms < st->prev.now_ms) {
        st->prev = *in;
        st->have_prev = true;
        return 0;
    }
    int64_t dt = in->now_ms - st->prev.now_ms;
    if (dt < MA_WINDOW_MS) return 0;
    const ma_rt_in_t p = st->prev;
    st->prev = *in;
    if (!e->limit && !(in->store && in->store_pages)) return 0;    /* without a limit every zone is in memory: no query waits for a zone (audit L18: the store's page-ins are still judged) */
    uint64_t h[5], inst = 0;
    for (int i = 0; i < 5; i++) {
        h[i] = delta(in->hist[i], p.hist[i]);
        inst += h[i];
    }
    uint64_t misses = delta(in->misses, p.misses), refused = delta(in->refused, p.refused);
    uint64_t pfull = delta(in->park_full, p.park_full), ptime = delta(in->park_timeout, p.park_timeout);
    uint64_t over = refused + pfull + ptime;
    uint64_t inst_s = inst * 1000 / (uint64_t)dt;
    /* the fetch capacity: the least of what fetch-concurrency allows (concurrency / mean time of a fetch: the histogram's middle values, in 0.1 ms),
     * what the ingest thread can do (the rate it managed over the share of time it was busy) and fetch-rate */
    uint64_t cap = 0;
    uint32_t util = 0;
    if (inst >= MA_FIT_MIN_INSTALLS) {
        uint64_t tenths = (h[0] * 5 + h[1] * 50 + h[2] * 500 + h[3] * 5000 + h[4] * 20000) / inst;
        if (tenths == 0) tenths = 1;
        cap = in->concurrency ? (uint64_t)in->concurrency * 10000 / tenths : 0;
        if (in->busy_pct >= 10 && (cap == 0 || inst_s * 100 / in->busy_pct < cap)) cap = inst_s * 100 / in->busy_pct;
        if (in->fetch_rate && (cap == 0 || in->fetch_rate < cap)) cap = in->fetch_rate;
        if (cap) util = (uint32_t)(inst_s * 100 / cap > 999 ? 999 : inst_s * 100 / cap);
    }
    /* most of the reads brought no zone: the queries wait for zones that are refused, or for a database that is away, and no memory helps (the line db.queries.dropped says why) */
    if (delta(in->failed, p.failed) > inst + delta(in->attaches, p.attaches)) over = 0;
    bool load = cap && util >= MA_UTIL_PCT;
    if (!e->limit) {                                           /* (no limit: only the page-ins) */
        load = false;
        over = 0;
    }
    /* audit L18: the Backend's faults that read from the disk (MA_FAULT_WARN: in faults, see dns_mem_advice.h) */
    const uint64_t pf = delta(in->majflt, p.majflt), pf_s = pf * 1000 / (uint64_t)dt;
    const bool hot = in->store && in->store_pages && !in->quiet && pf_s >= MA_FAULT_WARN;
    st->fault_windows = hot ? st->fault_windows + 1 : 0;
    const bool thrash = hot && (in->majflt >= in->store_pages / MA_PAGE || st->fault_windows >= MA_FAULT_WINDOWS);
    if (!load && over < MA_OVERLOAD_MIN && !thrash) return 0;
    if (!dns_said_once_per(&st->last_warn_ms, in->now_ms, MA_WARN_EVERY_MS)) return 0;
    char lim[80], rec[32], wm[32], sp[32];
    if (e->limit) lim_text(lim, sizeof(lim), e);
    else snprintf(lim, sizeof(lim), "unlimited");
    rec_text(rec, sizeof(rec), e->recommended, e->ram);
    ma_fmt_limit(wm, sizeof(wm), e->working_min);
    int w;
    size_t l;
    if (thrash && !load && over < MA_OVERLOAD_MIN) {
        ma_fmt_size(sp, sizeof(sp), in->store_pages);
        w = snprintf(buf, n, "the zone store is read from the disk again and again: in the last %" PRId64 " s the Backend had %" PRIu64 " page faults that read from the disk (%" PRIu64
                             "/s, %u windows of %d s in a row, %" PRIu64 " since the start; the store has %s of pages); the RAM does not hold the pages the queries need beside the Backend's heap "
                             "(memory-limit %s), so answers wait for the disk: a higher memory-limit does not help (it takes page cache for heap); add RAM, or keep the traffic on fewer zones",
                     dt / 1000, pf, pf_s, st->fault_windows, MA_WINDOW_MS / 1000, in->majflt, sp, lim);
        return LOG_WARNING;
    }
    w = snprintf(buf, n, "memory-limit %s is too small for the traffic: in the last %" PRId64 " s %" PRIu64 " queries (%" PRIu64 "/s) had to wait for a zone that was not in memory",
                 lim, dt / 1000, misses, misses * 1000 / (uint64_t)dt);
    l = snprintf_len(w, n);
    /* audit L13: with the zone store the zones that are not in memory are attached from it (the loader is not asked): the attaches are said, and the database's reads only when there were any */
    if (!in->store || inst) {
        w = snprintf(buf + l, n - l, " and %" PRIu64 " zones (%" PRIu64 "/s) were read from the database", inst, inst_s);
        l += snprintf_len(w, n - l);
    }
    if (in->store) {
        uint64_t att = delta(in->attaches, p.attaches);
        w = snprintf(buf + l, n - l, " and %" PRIu64 " zones (%" PRIu64 "/s) were attached from the store", att, att * 1000 / (uint64_t)dt);
        l += snprintf_len(w, n - l);
    }
    if (cap) {
        w = snprintf(buf + l, n - l, ", %u%% of the fetch capacity of about %" PRIu64 "/s (fetch-concurrency %u, ingest thread busy %u%%%s)", util, cap, in->concurrency, in->busy_pct,
                     in->fetch_rate ? ", fetch-rate set" : "");
        l += snprintf_len(w, n - l);
    }
    if (over) {
        /* (0.7 W3 / W6: these queries are dropped, never SERVFAIL by default; with not-ready-answer servfail the ones whose park-timeout ran out get SERVFAIL + EDE 14) */
    w = snprintf(buf + l, n - l, "; %" PRIu64 " queries were not answered for overload (park table full %" PRIu64 ", park-timeout %" PRIu64 ", refused %" PRIu64
                 "; dropped, or SERVFAIL + EDE 14 after park-timeout with not-ready-answer servfail)", over, pfull, ptime, refused);
        l += snprintf_len(w, n - l);
    }
    if (thrash && l < n) {
        snprintf(buf + l, n - l, "; the Backend had %" PRIu64 " page faults a second that read the zone store from the disk: the RAM does not hold the pages these zones need beside the Backend's "
                                 "heap, so a higher memory-limit does not help (it takes page cache for heap); add RAM, or keep the traffic on fewer zones", pf_s);
        return LOG_WARNING;
    }
    if (l < n)
        snprintf(buf + l, n - l, "; the zones that are asked for do not fit: set memory-limit to at least %s (half of the zones), recommended %s (every zone in memory, %u%% fit now)", wm, rec, e->fit_pct);
    return LOG_WARNING;
}
