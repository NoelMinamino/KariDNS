/*
 * test_mem_advice.c - dns_mem_advice.c (0.7 P-F): the memory a database needs, the thresholds of the sizing lines, and the run-time warning.
 *
 * Pure functions: the estimate from zone and record counts (the three bases), the share of zones that fit, the levels (INFO / NOTICE / WARNING / ERROR) and
 * their edges, the recommended memory-limit, the formatting of sizes and limits, the texts, the decision to say the lines again, and the run-time check
 * (fetch capacity from the histogram, the ingest thread's busy share and fetch-rate; the queries not answered for overload; once a minute).  The figures are checked
 * against the W9 measurements the constants come from (docs/karidns.md "Memory by number of zones"): the estimate must be within the manual's 10% of them.
 */
#include "dns_mem_advice.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

static int g_run, g_fail;
#define CHECK(cond, ...) do { g_run++; if (!(cond)) { g_fail++; fprintf(stderr, "[FAIL] line %d: ", __LINE__); fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); } } while (0)

static ma_in_t mk(uint64_t zones, uint64_t records, uint64_t limit) {
    ma_in_t in;
    memset(&in, 0, sizeof(in));
    in.zones = zones;
    in.have_records = true;
    in.records = records;
    in.limit = limit;
    in.fetch_conc = 16;
    return in;
}

static int within(uint64_t got, uint64_t want, unsigned pct) {
    uint64_t d = got > want ? got - want : want - got;
    return d * 100 <= want * pct;
}

static void test_w9_points(void) {
    ma_est_t e;
    ma_in_t in = mk(1000000, 11000000, 0);                       /* 1M small zones, every zone resident: 2,461 MB measured */
    ma_estimate(&in, &e);
    CHECK(e.basis == MA_BASIS_RECORDS && e.level == MA_LEVEL_INFO && e.fit_pct == 100, "1M small: basis %d level %d fit %u", e.basis, e.level, e.fit_pct);
    CHECK(within(e.backend_all, 2461ull << 20, 10), "1M small backend %llu MB", (unsigned long long)(e.backend_all >> 20));
    in = mk(100000, 9800000, 0);                                 /* 100k medium zones: 1,232 MB */
    ma_estimate(&in, &e);
    CHECK(within(e.backend_all, 1232ull << 20, 10), "100k medium backend %llu MB", (unsigned long long)(e.backend_all >> 20));
    in = mk(100000, 1100000, 0);                                 /* 100k small: 280 MB */
    ma_estimate(&in, &e);
    CHECK(within(e.backend_all, 280ull << 20, 10), "100k small backend %llu MB", (unsigned long long)(e.backend_all >> 20));
    in = mk(10000, 980000, 0);                                   /* 10k medium: 158 MB */
    ma_estimate(&in, &e);
    CHECK(within(e.backend_all, 158ull << 20, 12), "10k medium backend %llu MB", (unsigned long long)(e.backend_all >> 20));
    in = mk(100, 1100, 0);                                       /* 100 small: 36 MB */
    ma_estimate(&in, &e);
    CHECK(within(e.backend_all, 36ull << 20, 10), "100 small backend %llu MB", (unsigned long long)(e.backend_all >> 20));
    /* what the limit counts: 2.3 KB for a small zone, 11 KB for a medium one */
    in = mk(100000, 1100000, 0);
    ma_estimate(&in, &e);
    CHECK(within(e.avg_zone, 2300, 5), "small zone counts %llu B", (unsigned long long)e.avg_zone);
    in = mk(100000, 9800000, 0);
    ma_estimate(&in, &e);
    CHECK(within(e.avg_zone, 11260, 5), "medium zone counts %llu B", (unsigned long long)e.avg_zone);
    /* the loader: 213 MB at 1M zones without a limit, 635 MB with one */
    in = mk(1000000, 11000000, 1ull << 30);
    ma_estimate(&in, &e);
    CHECK(within(e.loader_all, 213ull << 20, 10), "loader without a limit %llu MB", (unsigned long long)(e.loader_all >> 20));
    CHECK(within(e.loader_limit, 635ull << 20, 10), "loader with a limit %llu MB", (unsigned long long)(e.loader_limit >> 20));
    /* the Backend under a limit of 1G: 1,409 MB measured at 1M small zones (the manual's formula: 70 MB + 0.45 KB x zones + resident) */
    CHECK(within(e.backend_limit, 1409ull << 20, 10), "1M small under 1G: Backend %llu MB", (unsigned long long)(e.backend_limit >> 20));
    CHECK(e.fit_pct >= 40 && e.fit_pct <= 45, "1M small under 1G: %u%% fit (432,041 of 1,000,000 in the measurement)", e.fit_pct);
}

static void test_bases(void) {
    ma_est_t e;
    ma_in_t in;
    memset(&in, 0, sizeof(in));
    in.zones = 1000;
    ma_estimate(&in, &e);                                        /* nothing known about the zones: assume 11 records */
    CHECK(e.basis == MA_BASIS_ASSUMED && e.records == 11000, "assumed: basis %d records %llu", e.basis, (unsigned long long)e.records);
    in.resident_zones = 50;                                      /* too few zones in memory to trust their size */
    in.resident_bytes = 50 * 20000;
    ma_estimate(&in, &e);
    CHECK(e.basis == MA_BASIS_ASSUMED, "50 zones in memory: still assumed (%d)", e.basis);
    in.resident_zones = 100;
    in.resident_bytes = 100 * 11270;                             /* medium zones */
    ma_estimate(&in, &e);
    CHECK(e.basis == MA_BASIS_RESIDENT && e.avg_zone == 11270 && e.counted_all == 11270000, "resident average: basis %d avg %llu all %llu", e.basis, (unsigned long long)e.avg_zone,
          (unsigned long long)e.counted_all);
    CHECK(within(e.records, 98000, 3), "records derived from the average: %llu", (unsigned long long)e.records);
    in.zones = 30;                                               /* every zone is in memory: the sample is the whole */
    in.resident_zones = 30;
    in.resident_bytes = 30 * 2300;
    ma_estimate(&in, &e);
    CHECK(e.basis == MA_BASIS_RESIDENT && e.counted_all == 30 * 2300, "all in memory: basis %d all %llu", e.basis, (unsigned long long)e.counted_all);
    in.resident_bytes = 30 * 600;                                /* an average below the base of a zone: no negative records */
    ma_estimate(&in, &e);
    CHECK(e.records == 0 && e.counted_all == 30 * 600, "tiny average: records %llu", (unsigned long long)e.records);
    in.have_records = true;                                      /* the real count wins */
    in.records = 5000;
    ma_estimate(&in, &e);
    CHECK(e.basis == MA_BASIS_RECORDS && e.records == 5000 && e.counted_all == 30 * MA_ZONE_BASE + 5000 * MA_RECORD, "counted: basis %d all %llu", e.basis, (unsigned long long)e.counted_all);
    in.zones = 0;
    in.have_records = false;
    in.resident_zones = 0;
    ma_estimate(&in, &e);
    CHECK(e.avg_zone == 0 && e.level == MA_LEVEL_INFO && e.fit_pct == 100, "no zones: avg %llu level %d", (unsigned long long)e.avg_zone, e.level);
    in = mk(0, 0, 64ull << 20);                                  /* a limit and no zone: nothing to say */
    ma_estimate(&in, &e);
    CHECK(e.level == MA_LEVEL_INFO && e.backend_limit == 0, "limit, no zones: level %d", e.level);
}

/* 0.7: with the zone store memory-limit counts the store's tables (private memory once written) before the zones: the recommended limit holds them on top, and a limit that holds the zones
 * alone does not fit them all any more */
static void test_store_tables(void) {
    ma_est_t e;
    ma_in_t in = mk(1000000, 11000000, 0);
    in.store_mode = MA_STORE_COPY;
    ma_estimate(&in, &e);
    const uint64_t all = e.counted_all, tab = e.tables;
    CHECK(tab == 1000000 * MA_STORE_TABLE_PER_ZONE, "tables %llu", (unsigned long long)tab);
    CHECK(e.recommended >= (all + tab) * 12 / 10 && e.recommended % (64ull << 20) == 0, "recommended with the tables %llu", (unsigned long long)e.recommended);
    in.limit = e.recommended;
    ma_estimate(&in, &e);
    CHECK(e.fit_pct == 100 && e.level == MA_LEVEL_INFO, "the recommended limit with the tables: fit %u level %d", e.fit_pct, e.level);
    in.limit = all / 95 * 100 + 100;                             /* (the zones alone at the high mark) */
    ma_estimate(&in, &e);
    CHECK(e.fit_pct < 100, "the tables take their share: fit %u", e.fit_pct);
    in.limit = tab;                                              /* (the tables alone fill the limit: the zones keep a tenth of it) */
    ma_estimate(&in, &e);
    CHECK(e.fit_pct < 10 && e.level != MA_LEVEL_INFO, "a limit the tables fill: fit %u", e.fit_pct);
}

static void test_levels(void) {
    ma_est_t e;
    /* 1M small zones: counted_all about 2.2 GB, recommended 2.2 GB x 1.2 rounded up to 64 MB */
    ma_in_t in = mk(1000000, 11000000, 0);
    ma_estimate(&in, &e);
    uint64_t all = e.counted_all, rec = e.recommended;
    CHECK(rec >= all * 12 / 10 && rec < all * 12 / 10 + (64ull << 20) && rec % (64ull << 20) == 0, "recommended %llu for %llu", (unsigned long long)rec, (unsigned long long)all);
    CHECK(e.working_min >= all / 2 && e.working_min < all * 6 / 10 + (64ull << 20), "half of the zones: %llu for %llu", (unsigned long long)e.working_min, (unsigned long long)all);
    /* no limit: INFO */
    CHECK(e.level == MA_LEVEL_INFO && e.limit == 0 && e.backend_limit == 0, "no limit: level %d", e.level);
    /* the recommended limit holds everything: INFO */
    in = mk(1000000, 11000000, rec);
    ma_estimate(&in, &e);
    CHECK(e.level == MA_LEVEL_INFO && e.fit_pct == 100, "recommended limit: level %d fit %u", e.level, e.fit_pct);
    /* the edge: the high mark of the limit is exactly what all zones count (95%) */
    in = mk(1000000, 11000000, all / 95 * 100 + 100);
    ma_estimate(&in, &e);
    CHECK(e.level == MA_LEVEL_INFO, "limit at the high mark: level %d fit %u", e.level, e.fit_pct);
    in = mk(1000000, 11000000, all / 95 * 100 - 1000);
    ma_estimate(&in, &e);
    CHECK(e.level == MA_LEVEL_NOTICE && e.fit_pct >= 99 && e.fit_pct < 100, "just below the high mark: level %d fit %u", e.level, e.fit_pct);
    /* 60% of the zones: NOTICE; 49%: WARNING (the edge is 50%) */
    in = mk(1000000, 11000000, all * 60 / 100 * 100 / 95);
    ma_estimate(&in, &e);
    CHECK(e.level == MA_LEVEL_NOTICE && e.fit_pct >= 59 && e.fit_pct <= 60, "60%%: level %d fit %u", e.level, e.fit_pct);
    in = mk(1000000, 11000000, all * 50 / 100 * 100 / 95 + 1000);
    ma_estimate(&in, &e);
    CHECK(e.level == MA_LEVEL_NOTICE && e.fit_pct == 50, "50%%: level %d fit %u", e.level, e.fit_pct);
    in = mk(1000000, 11000000, all * 49 / 100 * 100 / 95);
    ma_estimate(&in, &e);
    CHECK(e.level == MA_LEVEL_WARNING && e.fit_pct <= 49, "49%%: level %d fit %u", e.level, e.fit_pct);
    /* the example of the user: 1M small zones, 512M: a warning, 23% fit */
    in = mk(1000000, 11000000, 512ull << 20);
    ma_estimate(&in, &e);
    CHECK(e.level == MA_LEVEL_WARNING && e.fit_pct >= 20 && e.fit_pct <= 25, "512M: level %d fit %u", e.level, e.fit_pct);
    /* the limit cannot hold the zones of the reads in flight (4 x fetch-concurrency, at least 4 x 16 zones): ERROR.  Zones of 100,000 records are 10 MB each:
     * the smallest memory-limit (1M) cannot hold one */
    in = mk(1000, 1000ull * 100000, 0);
    ma_estimate(&in, &e);
    uint64_t zone64 = 64 * e.avg_zone;
    CHECK(e.fit_zones == 64 && e.avg_zone > 10000000, "big zones: fit_zones %u avg %llu", e.fit_zones, (unsigned long long)e.avg_zone);
    in.limit = 1ull << 20;
    ma_estimate(&in, &e);
    CHECK(e.level == MA_LEVEL_ERROR, "1M for 10 MB zones: level %d", e.level);
    in.limit = zone64 / 95 * 100 - 100000;
    ma_estimate(&in, &e);
    CHECK(e.level == MA_LEVEL_ERROR && e.fit_pct <= 7, "just below 64 zones: level %d fit %u", e.level, e.fit_pct);
    in.limit = zone64 / 95 * 100 + 100000;
    ma_estimate(&in, &e);
    CHECK(e.level == MA_LEVEL_WARNING && e.fit_pct >= 6, "just above 64 zones: level %d fit %u", e.level, e.fit_pct);
    in.fetch_conc = 256;                                         /* fetch-concurrency 256: 1024 zones */
    ma_estimate(&in, &e);
    CHECK(e.level == MA_LEVEL_ERROR && e.fit_zones == 1024 && e.fit_min > zone64 * 10, "fetch-concurrency 256: level %d fit_zones %u fit_min %llu", e.level, e.fit_zones, (unsigned long long)e.fit_min);
    in.fetch_conc = 0;                                           /* not known: the least */
    ma_estimate(&in, &e);
    CHECK(e.fit_zones == 64, "fetch-concurrency 0: %u zones", e.fit_zones);
    /* few zones: a small limit that holds them all is fine */
    in = mk(10, 110, 1ull << 20);
    ma_estimate(&in, &e);
    CHECK(e.level == MA_LEVEL_INFO, "10 zones in 1M: level %d", e.level);
    CHECK(strcmp(ma_level_name(MA_LEVEL_INFO), "ok") == 0 && strcmp(ma_level_name(MA_LEVEL_NOTICE), "notice") == 0 && strcmp(ma_level_name(MA_LEVEL_WARNING), "warning") == 0 &&
          strcmp(ma_level_name(MA_LEVEL_ERROR), "error") == 0, "level names");
}

static void test_format(void) {
    char b[64];
    ma_fmt_limit(b, sizeof(b), 2688ull << 20);
    CHECK(strcmp(b, "2688M") == 0, "limit 2688M: %s", b);
    ma_fmt_limit(b, sizeof(b), 4ull << 30);
    CHECK(strcmp(b, "4G") == 0, "limit 4G: %s", b);
    ma_fmt_limit(b, sizeof(b), (1ull << 20) + 1);
    CHECK(strcmp(b, "1025K") == 0, "limit rounds up to a K: %s", b);
    ma_fmt_limit(b, sizeof(b), 1800ull << 10);
    CHECK(strcmp(b, "1800K") == 0, "limit 1800K: %s", b);
    ma_fmt_limit(b, sizeof(b), 512ull << 20);
    CHECK(strcmp(b, "512M") == 0, "limit 512M: %s", b);
    ma_fmt_size(b, sizeof(b), 5ull << 29);
    CHECK(strcmp(b, "2.5 GB") == 0, "size 2.5 GB: %s", b);
    ma_fmt_size(b, sizeof(b), 36ull << 20);
    CHECK(strcmp(b, "36 MB") == 0, "size 36 MB: %s", b);
    ma_fmt_size(b, sizeof(b), 40 * 1024);
    CHECK(strcmp(b, "40 KB") == 0, "size 40 KB: %s", b);
    ma_fmt_size(b, sizeof(b), 700);
    CHECK(strcmp(b, "700 B") == 0, "size 700 B: %s", b);
    char tiny[6];                                                /* a buffer that is too small: cut, terminated, the length is what was written */
    size_t l = ma_fmt_size(tiny, sizeof(tiny), 5ull << 29);
    CHECK(l == 5 && strcmp(tiny, "2.5 G") == 0, "truncated size: %zu '%s'", l, tiny);
    l = ma_fmt_limit(tiny, sizeof(tiny), 123456ull << 20);
    CHECK(l <= 5 && strlen(tiny) == l, "truncated limit: %zu '%s'", l, tiny);
}

static void test_texts(void) {
    char t[1100];
    ma_est_t e;
    ma_in_t in = mk(1000000, 11000000, 0);
    ma_estimate(&in, &e);
    size_t l = ma_text_estimate(t, sizeof(t), &e);
    CHECK(l > 0 && strstr(t, "1000000 zone(s)") && strstr(t, "11000000 records counted") && strstr(t, "no memory-limit") && strstr(t, "would keep every zone"), "estimate, no limit: %s", t);
    CHECK(ma_text_advice(t, sizeof(t), &e) == 0 && t[0] == '\0', "no advice without a limit");
    l = ma_text_status(t, sizeof(t), &e);
    CHECK(l > 0 && strstr(t, "zones=1000000") && strstr(t, "no memory-limit") && strstr(t, "recommended=") && strstr(t, "status=ok"), "status, no limit: %s", t);
    in = mk(1000000, 11000000, 512ull << 20);
    ma_estimate(&in, &e);
    l = ma_text_estimate(t, sizeof(t), &e);
    CHECK(l > 0 && strstr(t, "memory-limit 512M keeps") && strstr(t, "% of the zones"), "estimate, limit: %s", t);
    l = ma_text_advice(t, sizeof(t), &e);
    CHECK(l > 0 && strstr(t, "keeps only") && strstr(t, "recommended") && strstr(t, "queries per second"), "advice, warning: %s", t);
    l = ma_text_status(t, sizeof(t), &e);
    CHECK(strstr(t, "memory-limit=512M") && strstr(t, "fit=") && strstr(t, "status=warning"), "status, limit: %s", t);
    in = mk(1000000, 11000000, e.counted_all * 70 / 100 * 100 / 95);
    ma_estimate(&in, &e);
    l = ma_text_advice(t, sizeof(t), &e);
    CHECK(l > 0 && strstr(t, "is below what every zone needs"), "advice, notice: %s", t);
    in = mk(1000, 1000ull * 100000, 1ull << 20);                 /* zones of 10 MB: the smallest limit holds none */
    ma_estimate(&in, &e);
    l = ma_text_advice(t, sizeof(t), &e);
    CHECK(l > 0 && strstr(t, "is too small") && strstr(t, "is not answered (not-ready-answer)"), "advice, error: %s", t);
    in = mk(1000000, 0, 0);
    in.have_records = false;
    ma_estimate(&in, &e);
    ma_text_estimate(t, sizeof(t), &e);
    CHECK(strstr(t, "assumed 11 records a zone"), "assumed basis in the text: %s", t);
    in.resident_zones = 1000;
    in.resident_bytes = 1000 * 2300;
    ma_estimate(&in, &e);
    ma_text_estimate(t, sizeof(t), &e);
    CHECK(strstr(t, "B a zone on average, from the zones in memory"), "resident basis in the text: %s", t);
    char small[40];                                              /* truncation never overruns and always terminates */
    l = ma_text_estimate(small, sizeof(small), &e);
    CHECK(l == sizeof(small) - 1 && strlen(small) == l, "estimate cut: %zu", l);
    l = ma_text_status(small, sizeof(small), &e);
    CHECK(strlen(small) == l && l <= sizeof(small) - 1, "status cut: %zu", l);
    in = mk(1000, 1000ull * 100000, 1ull << 20);
    ma_estimate(&in, &e);
    l = ma_text_advice(small, sizeof(small), &e);
    CHECK(strlen(small) == l && l <= sizeof(small) - 1, "advice cut: %zu", l);
    l = ma_text_status(small, sizeof(small), &e);
    CHECK(strlen(small) == l && l <= sizeof(small) - 1, "status (limit) cut: %zu", l);
    /* F-2 (review 2026-11-22): a buffer of no size gets nothing and the length is 0 (n - l - 1 underflowed to SIZE_MAX) */
    small[0] = 'x';
    l = ma_text_status(small, 0, &e);
    CHECK(l == 0 && small[0] == 'x', "status into 0 bytes: %zu", l);
    l = ma_text_advice(small, 0, &e);
    CHECK(l == 0 && small[0] == 'x', "advice into 0 bytes: %zu", l);
    l = ma_text_estimate(small, 0, &e);
    CHECK(l == 0 && small[0] == 'x', "estimate into 0 bytes: %zu", l);
    e.limit = 0;
    l = ma_text_status(small, 0, &e);
    CHECK(l == 0 && small[0] == 'x', "status (no limit) into 0 bytes: %zu", l);
}

static void test_report_due(void) {
    ma_rt_t st;
    memset(&st, 0, sizeof(st));
    ma_est_t e;
    ma_in_t in = mk(1000, 11000, 0);
    ma_estimate(&in, &e);
    CHECK(ma_rt_report_due(&st, &e, false), "the first time");
    CHECK(!ma_rt_report_due(&st, &e, false), "nothing moved");
    CHECK(ma_rt_report_due(&st, &e, true), "an event says it again");
    in = mk(1050, 11550, 0);                                     /* +5%: not enough */
    ma_estimate(&in, &e);
    CHECK(!ma_rt_report_due(&st, &e, false), "5%% more zones");
    in = mk(1100, 12100, 0);                                     /* +10%: enough */
    ma_estimate(&in, &e);
    CHECK(ma_rt_report_due(&st, &e, false), "10%% more zones");
    in = mk(1100, 12100, 8ull << 20);                            /* a limit: changed */
    ma_estimate(&in, &e);
    CHECK(ma_rt_report_due(&st, &e, false), "the limit changed");
    in.limit = 16ull << 20;
    ma_estimate(&in, &e);
    CHECK(ma_rt_report_due(&st, &e, false), "the limit changed again");
    in = mk(1100, 12100, 64ull << 10);                           /* the level moved (to ERROR) with the same zones */
    ma_estimate(&in, &e);
    ma_rt_report_due(&st, &e, false);
    ma_in_t in2 = mk(1100, 12100, 64ull << 10);
    in2.have_records = false;                                    /* the basis moved */
    ma_est_t e2;
    ma_estimate(&in2, &e2);
    CHECK(ma_rt_report_due(&st, &e2, false), "the basis changed");
    ma_rt_t st2;
    memset(&st2, 0, sizeof(st2));
    ma_in_t in3 = mk(1000, 11000, 1ull << 30);
    ma_estimate(&in3, &e);
    ma_rt_report_due(&st2, &e, false);
    ma_in_t in4 = mk(1000, 11000, 1ull << 30);
    in4.limit = 1ull << 30;
    in4.zones = 1000;
    in4.records = 11000000000ull;                                /* the same limit and zones, but the zones got huge: the level moved */
    ma_estimate(&in4, &e);
    CHECK(ma_rt_report_due(&st2, &e, false), "the level changed: %d", e.level);
    ma_est_t z;
    in = mk(0, 0, 0);
    ma_rt_t st3;
    memset(&st3, 0, sizeof(st3));
    ma_estimate(&in, &z);
    CHECK(ma_rt_report_due(&st3, &z, false), "zero zones the first time");
    CHECK(!ma_rt_report_due(&st3, &z, false), "zero zones again (no division by zero)");
}

static ma_rt_in_t rt0(int64_t now) {
    ma_rt_in_t in;
    memset(&in, 0, sizeof(in));
    in.now_ms = now;
    in.concurrency = 16;
    return in;
}

static void test_runtime(void) {
    char t[1100];
    ma_est_t e;
    ma_in_t ein = mk(1000000, 11000000, 256ull << 20);
    ma_estimate(&ein, &e);
    ma_rt_t st;
    memset(&st, 0, sizeof(st));
    ma_rt_in_t a = rt0(1000);
    CHECK(ma_rt_tick(&st, &a, &e, t, sizeof(t)) == 0, "the first call only takes the start of the window");
    a = rt0(5000);
    a.park_timeout = 1000;
    CHECK(ma_rt_tick(&st, &a, &e, t, sizeof(t)) == 0, "the window is not over");
    /* a quiet window: 30 fetches/s of 1 ms, nothing refused: no warning */
    a = rt0(11000);
    a.hist[0] = 300;
    a.misses = 400;
    a.issued = 300;
    a.busy_pct = 5;
    CHECK(ma_rt_tick(&st, &a, &e, t, sizeof(t)) == 0, "a quiet window");
    /* the fetches use the capacity: 1,800 in 10 s of 10..100 ms with 16 in flight: 16 / 0.05 s = 320/s, 180/s is 56%; at 3,000 it is 94% */
    ma_rt_in_t b = rt0(21000);
    b.hist[0] = a.hist[0];
    b.hist[2] = 3000;
    b.misses = a.misses + 5000;
    b.busy_pct = 20;
    int p = ma_rt_tick(&st, &b, &e, t, sizeof(t));
    CHECK(p == LOG_WARNING, "capacity used: priority %d", p);
    CHECK(strstr(t, "memory-limit 256M is too small for the traffic") && strstr(t, "5000 queries") && strstr(t, "3000 zones") && strstr(t, "fetch capacity of about") && strstr(t, "recommended"),
          "capacity warning text: %s", t);
    CHECK(strstr(t, "%% of the fetch capacity") == NULL && strstr(t, "% of the fetch capacity"), "the share is said: %s", t);
    CHECK(strstr(t, "SERVFAIL") == NULL, "no SERVFAIL when nothing was refused: %s", t);
    /* at most once a minute while it lasts */
    ma_rt_in_t c = b;
    for (int64_t now = 31000; now <= 71000; now += 10000) {       /* 10, 20 ... 50 s after the warning: the same load, not said again */
        c.now_ms = now;
        c.hist[2] += 3000;
        CHECK(ma_rt_tick(&st, &c, &e, t, sizeof(t)) == 0, "%lld s after the warning: not said again", (long long)(now - 21000) / 1000);
    }
    c.now_ms = 82000;
    c.hist[2] += 3000;
    p = ma_rt_tick(&st, &c, &e, t, sizeof(t));
    CHECK(p == LOG_WARNING, "61 s later: said again (%d)", p);
    /* overload: queries answered SERVFAIL + EDE 14, even when the capacity is not used up */
    memset(&st, 0, sizeof(st));
    a = rt0(0);
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    b = rt0(10000);
    b.park_timeout = 7;
    b.park_full = 2;
    b.refused = 1;                                               /* 10 in all */
    p = ma_rt_tick(&st, &b, &e, t, sizeof(t));
    CHECK(p == LOG_WARNING && strstr(t, "10 queries were not answered for overload") && strstr(t, "with not-ready-answer servfail") && strstr(t, "park table full 2") && strstr(t, "park-timeout 7") && strstr(t, "refused 1") &&
          strstr(t, "fetch capacity") == NULL, "overload text: %d %s", p, t);
    memset(&st, 0, sizeof(st));
    a = rt0(0);
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    b = rt0(10000);
    b.park_timeout = MA_OVERLOAD_MIN - 1;
    CHECK(ma_rt_tick(&st, &b, &e, t, sizeof(t)) == 0, "one below the overload threshold");
    /* the queries wait for a zone that is refused: most of the reads bring no zone, and no memory-limit helps.  When as many zones come as do not, it is said as before */
    for (int k = 0; k < 2; k++) {
        memset(&st, 0, sizeof(st));
        a = rt0(0);
        ma_rt_tick(&st, &a, &e, t, sizeof(t));
        b = rt0(10000);
        b.store = true;
        b.park_full = 5000;
        b.misses = 200000;
        b.failed = 1000;
        b.attaches = k ? 1000 : 3;
        p = ma_rt_tick(&st, &b, &e, t, sizeof(t));
        CHECK(k ? p == LOG_WARNING && strstr(t, "too small for the traffic") : p == 0, "reads that bring no zone, %d: %d %s", k, p, t);
    }
    /* the capacity from fetch-rate and from the ingest thread's busy share, and the text of both */
    memset(&st, 0, sizeof(st));
    a = rt0(0);
    a.concurrency = 256;
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    b = rt0(10000);
    b.concurrency = 256;
    b.hist[0] = 1500;                                            /* 150/s of 0.5 ms: concurrency would allow 256 / 0.0005 = 512,000/s */
    b.fetch_rate = 200;                                          /* but fetch-rate is 200/s: 75% */
    p = ma_rt_tick(&st, &b, &e, t, sizeof(t));
    CHECK(p == LOG_WARNING && strstr(t, "75% of the fetch capacity of about 200/s") && strstr(t, "fetch-rate set"), "fetch-rate is the capacity: %d %s", p, t);
    memset(&st, 0, sizeof(st));
    a = rt0(0);
    a.concurrency = 256;
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    b = rt0(10000);
    b.concurrency = 256;
    b.hist[0] = 4000;                                            /* 400/s, the ingest thread was busy 80% of the time: it can do 500/s, so this is 80% */
    b.busy_pct = 80;
    p = ma_rt_tick(&st, &b, &e, t, sizeof(t));
    CHECK(p == LOG_WARNING && strstr(t, "80% of the fetch capacity of about 500/s") && strstr(t, "ingest thread busy 80%"), "the ingest thread is the capacity: %d %s", p, t);
    /* too few fetches to judge the capacity, no overload: nothing */
    memset(&st, 0, sizeof(st));
    a = rt0(0);
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    b = rt0(10000);
    b.hist[4] = MA_FIT_MIN_INSTALLS - 1;
    b.busy_pct = 100;
    CHECK(ma_rt_tick(&st, &b, &e, t, sizeof(t)) == 0, "too few fetches to judge");
    /* concurrency 0 (not known) and no busy share: no capacity, but the overload is still said; the text has no capacity */
    memset(&st, 0, sizeof(st));
    a = rt0(0);
    a.concurrency = 0;
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    b = rt0(10000);
    b.concurrency = 0;
    b.hist[3] = 100;
    b.park_timeout = 50;
    p = ma_rt_tick(&st, &b, &e, t, sizeof(t));
    CHECK(p == LOG_WARNING && strstr(t, "fetch capacity") == NULL && strstr(t, "50 queries"), "no capacity known: %d %s", p, t);
    /* a very slow fetch (the last bucket): the capacity is concurrency / 2 s */
    memset(&st, 0, sizeof(st));
    a = rt0(0);
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    b = rt0(10000);
    b.hist[4] = 100;                                             /* 10/s of 2 s with 16 in flight: capacity 8/s, used 125% */
    p = ma_rt_tick(&st, &b, &e, t, sizeof(t));
    CHECK(p == LOG_WARNING && strstr(t, "125% of the fetch capacity of about 8/s"), "slow fetches: %d %s", p, t);
    /* an extreme rate does not overflow the share */
    memset(&st, 0, sizeof(st));
    a = rt0(0);
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    b = rt0(10000);
    b.hist[4] = 1000000;
    p = ma_rt_tick(&st, &b, &e, t, sizeof(t));
    CHECK(p == LOG_WARNING && strstr(t, "999% of the fetch capacity"), "share capped: %d %s", p, t);
    /* without a limit every zone is in memory: nothing is said at run time */
    ma_est_t nl;
    ma_in_t nin = mk(1000000, 11000000, 0);
    ma_estimate(&nin, &nl);
    memset(&st, 0, sizeof(st));
    a = rt0(0);
    ma_rt_tick(&st, &a, &nl, t, sizeof(t));
    b = rt0(10000);
    b.park_timeout = 1000;
    CHECK(ma_rt_tick(&st, &b, &nl, t, sizeof(t)) == 0, "no limit: nothing at run time");
    /* the clock going back starts a new window */
    memset(&st, 0, sizeof(st));
    a = rt0(50000);
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    b = rt0(1000);
    b.park_timeout = 1000;
    CHECK(ma_rt_tick(&st, &b, &e, t, sizeof(t)) == 0, "the clock went back: a new window");
    /* the counters going back (a restart of a counter) are not negative rates */
    b = rt0(12000);
    b.park_timeout = 0;
    CHECK(ma_rt_tick(&st, &b, &e, t, sizeof(t)) == 0, "no negative deltas");
    /* a buffer that is too small: cut and terminated */
    memset(&st, 0, sizeof(st));
    a = rt0(0);
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    b = rt0(10000);
    b.park_timeout = 100;
    b.hist[2] = 1000;
    char small[60];
    p = ma_rt_tick(&st, &b, &e, small, sizeof(small));
    CHECK(p == LOG_WARNING && strlen(small) < sizeof(small), "cut text: %s", small);
}

/* the ZFS sum: the Backend's heap, the ARC, the loader and a gigabyte for the system have to fit in RAM */
static void test_arc(void) {
    ma_arc_t a;
    char t[512];
    ma_arc_sum(2ull << 30, 4ull << 30, 20ull << 20, 16ull << 30, &a);
    CHECK(a.level == MA_LEVEL_INFO && a.total == (2ull << 30) + (4ull << 30) + (20ull << 20) + MA_ARC_OTHER && a.pct == 43 && a.arc_fit == (16ull << 30) - (2ull << 30) - (20ull << 20) - MA_ARC_OTHER, "arc fits: level %d pct %u", a.level, a.pct);
    CHECK(ma_text_arc(t, sizeof(t), &a) > 0 && strstr(t, "memory on ZFS") && !strstr(t, "lower vfs.zfs.arc.max"), "arc text %s", t);
    ma_arc_sum(2ull << 30, 12ull << 30, 20ull << 20, 16ull << 30, &a);
    CHECK(a.level == MA_LEVEL_NOTICE && ma_text_arc(t, sizeof(t), &a) > 0 && strstr(t, "little is left over"), "arc notice: %s", t);
    ma_arc_sum(2ull << 30, 16ull << 30, 20ull << 20, 16ull << 30, &a);
    CHECK(a.level == MA_LEVEL_WARNING && ma_text_arc(t, sizeof(t), &a) > 0 && strstr(t, "lower vfs.zfs.arc.max"), "arc warning: %s", t);
    CHECK(ma_text_arc(t, 0, &a) == 0, "arc warning into 0 bytes (F-2)");
    ma_arc_sum(2ull << 30, 16ull << 30, 20ull << 20, 0, &a);         /* the RAM is not known: nothing to compare with */
    CHECK(a.level == MA_LEVEL_INFO && a.pct == 0 && a.arc_fit == 0, "arc without ram");
    ma_arc_sum(20ull << 30, 16ull << 30, 20ull << 20, 1ull << 30, &a);   /* the rest alone does not fit */
    CHECK(a.arc_fit == 0 && a.level == MA_LEVEL_WARNING, "arc rest does not fit");
}

/* 0.7.x: the default memory-limit from the RAM, the limit in force for the three ways of writing it, and how the texts name a default */
static void test_default_limit(void) {
    CHECK(ma_default_limit(512ull << 20) == 128ull << 20, "512 MB of RAM: %llu", (unsigned long long)ma_default_limit(512ull << 20));
    CHECK(ma_default_limit(1ull << 30) == 384ull << 20, "1 GB: %llu", (unsigned long long)ma_default_limit(1ull << 30));
    CHECK(ma_default_limit(1027715072ull) == 362ull << 20, "a 1 GB VM's hw.physmem (980 MB): %llu", (unsigned long long)ma_default_limit(1027715072ull));
    CHECK(ma_default_limit(16ull << 30) == (16ull << 30) / 2 - (128ull << 20), "16 GB: %llu", (unsigned long long)ma_default_limit(16ull << 30));
    CHECK(ma_default_limit(256ull << 20) == MA_DEFAULT_MIN && ma_default_limit(300ull << 20) == MA_DEFAULT_MIN && ma_default_limit(100ull << 20) == MA_DEFAULT_MIN, "small RAM: the minimum");
    CHECK(ma_default_limit(0) == ma_default_limit(MA_DEFAULT_RAM_UNKNOWN), "RAM not known: as for 1 GB");
    CHECK(ma_default_limit((1ull << 30) + 12345) % (1ull << 20) == 0, "a MiB multiple");
    bool d = true;
    CHECK(ma_effective_limit(3ull << 30, false, true, 1ull << 30, &d) == 3ull << 30 && !d, "written: as written");
    d = true;
    CHECK(ma_effective_limit(0, true, true, 1ull << 30, &d) == 0 && !d, "unlimited: no limit");
    d = true;
    CHECK(ma_effective_limit(0, false, false, 1ull << 30, &d) == 0 && !d, "store none: no default (a limit makes the start lazy there)");
    CHECK(ma_effective_limit(64ull << 20, false, false, 1ull << 30, NULL) == 64ull << 20, "store none: a written limit is kept");
    d = false;
    CHECK(ma_effective_limit(0, false, true, 1ull << 30, &d) == 384ull << 20 && d, "not written: the default");
    CHECK(ma_effective_limit(0, false, true, 512ull << 20, NULL) == 128ull << 20, "is_default may be NULL");
#if defined(__FreeBSD__)
    CHECK(ma_host_ram() >= (64ull << 20), "hw.physmem of this host: %llu", (unsigned long long)ma_host_ram());
#else
    CHECK(ma_host_ram() == 0, "no hw.physmem here");
#endif
#if !defined(_WIN32)
    {   /* re-audit L-1: KARIDNS_TEST_PHYSMEM (this test is built with KARIDNS_UNIT_TEST) is taken only when it is a plain number of bytes in 16 MiB .. 1 PiB */
        const uint64_t host = ma_host_ram();
        setenv("KARIDNS_TEST_PHYSMEM", "314572800", 1);
        CHECK(ma_host_ram() == 314572800ull, "KARIDNS_TEST_PHYSMEM 300 MB: %llu", (unsigned long long)ma_host_ram());
        static const char *const bad[] = { "", "abc", "-1", " 314572800", "314572800x", "1048576", "99999999999999999999", "1125899906842625", "+314572800" };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            setenv("KARIDNS_TEST_PHYSMEM", bad[i], 1);
            CHECK(ma_host_ram() == host, "KARIDNS_TEST_PHYSMEM \"%s\" is ignored: %llu", bad[i], (unsigned long long)ma_host_ram());
        }
        setenv("KARIDNS_TEST_PHYSMEM", "1125899906842624", 1);
        CHECK(ma_host_ram() == (1ull << 50), "KARIDNS_TEST_PHYSMEM 1 PiB is the ceiling");
        unsetenv("KARIDNS_TEST_PHYSMEM");
    }
#endif
    char t[600];
    size_t l = ma_text_default(t, sizeof(t), 384ull << 20, 1ull << 30);
    CHECK(l == strlen(t) && strstr(t, "memory-limit is not set: 384M is used") && strstr(t, "half of the 1.0 GB of RAM above 256 MB, at least 64M") && strstr(t, "memory-limit unlimited"), "default text: %s", t);
    ma_text_default(t, sizeof(t), 384ull << 20, 0);
    CHECK(strstr(t, "the RAM is not known: 384M is used") != NULL, "default text, RAM unknown: %s", t);
    ma_in_t in = mk(1000, 11000, 384ull << 20);
    in.limit_default = true;
    in.ram = 1ull << 30;
    ma_est_t e;
    ma_estimate(&in, &e);
    CHECK(e.limit_default && e.ram == 1ull << 30 && e.fit_pct == 100 && e.level == MA_LEVEL_INFO, "default limit, every zone fits: default %d fit %u level %d", e.limit_default, e.fit_pct, e.level);
    ma_text_estimate(t, sizeof(t), &e);
    CHECK(strstr(t, "memory-limit 384M (the default from 1.0 GB of RAM) keeps 100%") != NULL, "estimate names the default: %s", t);
    ma_text_status(t, sizeof(t), &e);
    CHECK(strstr(t, "memory-limit=384M (default) fit=100%") != NULL, "status names the default: %s", t);
    in.ram = 0;
    in.zones = 1000000;
    in.records = 11000000;
    ma_estimate(&in, &e);
    ma_text_advice(t, sizeof(t), &e);
    CHECK(e.level == MA_LEVEL_WARNING && strstr(t, "memory-limit 384M (the default) keeps only"), "advice names the default: %s", t);
    in.limit_default = false;
    ma_estimate(&in, &e);
    ma_text_advice(t, sizeof(t), &e);
    CHECK(!e.limit_default && strstr(t, "memory-limit 384M keeps only"), "a written limit is named bare: %s", t);
    in.limit = 0;
    in.limit_default = true;                                   /* (no limit: nothing is a default) */
    ma_estimate(&in, &e);
    CHECK(!e.limit_default, "unlimited is not a default");
}

/* 0.7.x: memory-limit auto and <N>%: the value from the RAM, the minimum, the start line, and how the sizing lines, the status and the advice name them */
static void test_auto_pct(void) {
    char t[1100];
    ma_limit_t l;
    const uint64_t G = 1ull << 30, M = 1ull << 20;
    ma_limit_resolve(0, false, true, 0, true, G, &l);
    CHECK(l.limit == 384 * M && l.is_auto && !l.is_default && !l.pct && !l.raised, "auto, 1 GB: %llu", (unsigned long long)l.limit);
    ma_limit_resolve(0, false, true, 0, false, G, &l);
    CHECK(l.limit == 384 * M && l.is_auto, "auto without the store: the formula all the same (written)");
    ma_limit_resolve(0, false, true, 0, true, 0, &l);
    CHECK(l.limit == 384 * M, "auto, the RAM not known: as for 1 GB");
    ma_limit_resolve(0, false, false, 25, true, 4 * G, &l);
    CHECK(l.limit == G && l.pct == 25 && !l.raised && l.share == G, "25%% of 4 GB: %llu", (unsigned long long)l.limit);
    ma_limit_resolve(0, false, false, 25, false, 4 * G, &l);
    CHECK(l.limit == G, "25%% without the store");
    ma_limit_resolve(0, false, false, 33, true, 1000 * M + 12345, &l);
    CHECK(l.limit == 330 * M && (l.limit & (M - 1)) == 0, "rounded down to a MiB: %llu", (unsigned long long)l.limit);
    ma_limit_resolve(0, false, false, 100, true, 16 * G, &l);
    CHECK(l.limit == 16 * G, "100%%");
    ma_limit_resolve(0, false, false, 100, true, 4096 * G, &l);
    CHECK(l.limit == 1024 * G, "at most 1 TiB");
    ma_limit_resolve(0, false, false, 5, true, G, &l);
    CHECK(l.limit == MA_DEFAULT_MIN && l.raised && l.share == 51 * M, "5%% of 1 GB = 51M, raised to 64M: %llu %llu", (unsigned long long)l.limit, (unsigned long long)l.share);
    ma_limit_resolve(0, false, false, 50, true, 0, &l);
    CHECK(l.limit == 512 * M, "50%%, the RAM not known: of 1 GB");
    ma_limit_resolve(0, false, false, 25, true, UINT64_MAX, &l);
    CHECK(l.limit == 1024 * G, "no overflow at the largest RAM");
    /* the other forms are ma_effective_limit()'s */
    ma_limit_resolve(512 * M, false, false, 0, true, G, &l);
    CHECK(l.limit == 512 * M && !l.is_default && !l.is_auto && !l.pct, "a size");
    ma_limit_resolve(0, true, false, 0, true, G, &l);
    CHECK(l.limit == 0, "unlimited");
    ma_limit_resolve(0, false, false, 0, true, G, &l);
    CHECK(l.limit == 384 * M && l.is_default, "not written, store");
    ma_limit_resolve(0, false, false, 0, false, G, &l);
    CHECK(l.limit == 0 && !l.is_default, "not written, no store: none (unchanged)");
    /* the start lines */
    ma_limit_resolve(0, false, true, 0, true, G, &l);
    CHECK(ma_text_limit(t, sizeof(t), &l, G) > 0 && strstr(t, "memory-limit auto: 384M is used (half of the 1.0 GB of RAM above 256 MB, at least 64M)"), "auto line: %s", t);
    ma_limit_resolve(0, false, false, 25, true, 4 * G, &l);
    CHECK(ma_text_limit(t, sizeof(t), &l, 4 * G) > 0 && strstr(t, "memory-limit 25%: 1G is used (25% of the 4.0 GB of RAM)"), "pct line: %s", t);
    ma_limit_resolve(0, false, false, 5, true, G, &l);
    CHECK(ma_text_limit(t, sizeof(t), &l, G) > 0 && strstr(t, "memory-limit 5%: 5% of the 1.0 GB of RAM is 51M, below the minimum of 64M: 64M is used"), "raised line: %s", t);
    ma_limit_resolve(0, false, false, 50, true, 0, &l);
    CHECK(ma_text_limit(t, sizeof(t), &l, 0) > 0 && strstr(t, "the RAM is not known: 1 GB is assumed"), "pct, RAM unknown: %s", t);
    ma_limit_resolve(0, false, false, 0, true, G, &l);
    CHECK(ma_text_limit(t, sizeof(t), &l, G) > 0 && strstr(t, "memory-limit is not set: 384M is used"), "the default line as before: %s", t);
    ma_limit_resolve(512 * M, false, false, 0, true, G, &l);
    CHECK(ma_text_limit(t, sizeof(t), &l, G) == 0 && t[0] == '\0', "a size: no line");
    ma_limit_resolve(0, true, false, 0, true, G, &l);
    CHECK(ma_text_limit(t, sizeof(t), &l, G) == 0, "unlimited: no line");
    /* the sizing lines, the status and the advice: the form, and the recommendation as a share of the RAM */
    ma_est_t e;
    ma_in_t in = mk(1000000, 11000000, G);
    in.ram = 4 * G;
    in.limit_pct = 25;
    ma_estimate(&in, &e);
    ma_text_estimate(t, sizeof(t), &e);
    CHECK(strstr(t, "memory-limit 1G (25% of 4.0 GB of RAM) keeps") != NULL, "estimate names the share: %s", t);
    ma_text_status(t, sizeof(t), &e);
    CHECK(strstr(t, "memory-limit=1G (25%) fit=") != NULL, "status: %s", t);
    ma_text_advice(t, sizeof(t), &e);
    CHECK(e.level >= MA_LEVEL_NOTICE && strstr(t, "recommended 2688M or 66%") != NULL, "advice gives the share: %s", t);
    in.limit_pct = 0;
    in.limit_auto = true;
    ma_estimate(&in, &e);
    ma_text_estimate(t, sizeof(t), &e);
    CHECK(strstr(t, "memory-limit 1G (auto from 4.0 GB of RAM) keeps") != NULL, "estimate names auto: %s", t);
    ma_text_status(t, sizeof(t), &e);
    CHECK(strstr(t, "memory-limit=1G (auto) fit=") != NULL, "status auto: %s", t);
    in.limit_auto = false;
    in.ram = G;                                                  /* the recommendation is above the RAM: no share */
    ma_estimate(&in, &e);
    ma_text_advice(t, sizeof(t), &e);
    CHECK(strstr(t, "recommended 2688M (") != NULL && strstr(t, "2688M or") == NULL, "no share above the RAM: %s", t);
    in.limit = 0;                                                /* (no limit: nothing is auto or a share) */
    in.limit_auto = true;
    in.limit_pct = 10;
    ma_estimate(&in, &e);
    CHECK(!e.limit_auto && e.limit_pct == 0, "no limit: no form");
}

/* audit L13: with the zone store the zones that are not in memory are attached from it: the run-time warning says the attaches, and the database's reads only when there were any */
static void test_runtime_store(void) {
    char t[1100];
    ma_est_t e;
    ma_in_t ein = mk(1000000, 11000000, 256ull << 20);
    ma_estimate(&ein, &e);
    ma_rt_t st;
    memset(&st, 0, sizeof(st));
    ma_rt_in_t a = rt0(0);
    a.store = true;
    a.attaches = 1000;
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    ma_rt_in_t b = rt0(10000);
    b.store = true;
    b.attaches = 1000 + 25000;                                   /* 2,500/s attached, none read from the database */
    b.misses = 30000;
    b.park_timeout = 20;
    int p = ma_rt_tick(&st, &b, &e, t, sizeof(t));
    CHECK(p == LOG_WARNING && strstr(t, "30000 queries (3000/s) had to wait for a zone that was not in memory and 25000 zones (2500/s) were attached from the store") &&
          strstr(t, "read from the database") == NULL, "store, attaches only: %d %s", p, t);
    /* both: the reads of the database are said, then the attaches */
    memset(&st, 0, sizeof(st));
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    b.hist[1] = 400;
    p = ma_rt_tick(&st, &b, &e, t, sizeof(t));
    CHECK(p == LOG_WARNING && strstr(t, "and 400 zones (40/s) were read from the database and 25000 zones (2500/s) were attached from the store"), "store, both: %d %s", p, t);
    /* no store: as before, the database part even when it is 0, and no attaches */
    memset(&st, 0, sizeof(st));
    a.store = false;
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    b.store = false;
    b.hist[1] = 0;
    p = ma_rt_tick(&st, &b, &e, t, sizeof(t));
    CHECK(p == LOG_WARNING && strstr(t, "and 0 zones (0/s) were read from the database") && strstr(t, "attached") == NULL, "no store: %d %s", p, t);
    /* a short buffer is cut, never overrun */
    memset(&st, 0, sizeof(st));
    a.store = b.store = true;
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    char small[40];
    p = ma_rt_tick(&st, &b, &e, small, sizeof(small));
    CHECK(p == LOG_WARNING && strlen(small) == sizeof(small) - 1, "short buffer: %zu", strlen(small));
}

/* audit L12: without the store and without memory-limit, the CRIT line when the Backend's estimate is above the RAM (after the load), or above three quarters of it (while it runs) */
static void test_over_ram(void) {
    char t[1100];
    ma_est_t e;
    ma_in_t in = mk(1000000, 11000000, 0);                       /* 1M small zones: about 2.4 GB of Backend */
    in.ram = 1ull << 30;
    ma_estimate(&in, &e);
    size_t l = ma_text_over_ram(t, sizeof(t), &e, false, false);
    CHECK(l > 0 && strstr(t, "1000000 zone(s) need a Backend of about 2.") && strstr(t, "more than the 1.0 GB of RAM") && strstr(t, "`store \"<directory>\";`") && strstr(t, "memory-limit"),
          "1M zones on 1 GB: %s", t);
    CHECK(ma_text_over_ram(t, sizeof(t), &e, true, false) == 0 && t[0] == '\0', "the store is on: nothing");
    in.ram = 4ull << 30;
    ma_estimate(&in, &e);
    CHECK(ma_text_over_ram(t, sizeof(t), &e, false, false) == 0, "it fits in 4 GB");
    in.ram = 0;
    ma_estimate(&in, &e);
    CHECK(ma_text_over_ram(t, sizeof(t), &e, false, false) == 0, "the RAM is not known");
    in = mk(1000000, 11000000, 512ull << 20);
    in.ram = 1ull << 30;
    ma_estimate(&in, &e);
    CHECK(ma_text_over_ram(t, sizeof(t), &e, false, false) == 0, "a memory-limit: nothing");
    /* while loading: the zones so far, against three quarters of the RAM (1 GB: 768 MB) */
    ma_in_t ld;
    memset(&ld, 0, sizeof(ld));
    ld.ram = 1ull << 30;
    ld.zones = ld.resident_zones = 250000;                       /* 250k zones of 2,300 counted bytes: about 670 MB of Backend, below 768 MB */
    ld.resident_bytes = 250000ull * 2300;
    ma_estimate(&ld, &e);
    CHECK(ma_text_over_ram(t, sizeof(t), &e, false, true) == 0, "250k zones loaded on 1 GB: not yet (%llu MB)", (unsigned long long)(e.backend_all >> 20));
    ld.zones = ld.resident_zones = 320000;                       /* about 810 MiB: above 768 MB, below the RAM */
    ld.resident_bytes = 320000ull * 2300;
    ma_estimate(&ld, &e);
    l = ma_text_over_ram(t, sizeof(t), &e, false, true);
    CHECK(l > 0 && strstr(t, "the load has 320000 zone(s) in memory so far") && strstr(t, "of the 1.0 GB of RAM"), "300k zones loaded on 1 GB: %s (%llu MB)", t, (unsigned long long)(e.backend_all >> 20));
    CHECK(ma_text_over_ram(t, sizeof(t), &e, false, false) == 0, "the same, after the load: below the RAM");
    ld.ram = 200ull << 20;                                       /* 150 MB is three quarters of it */
    ma_estimate(&ld, &e);
    CHECK(ma_text_over_ram(t, sizeof(t), &e, false, true) > 0, "200 MB of RAM");
    ld.zones = 0;
    ma_estimate(&ld, &e);
    CHECK(ma_text_over_ram(t, sizeof(t), &e, false, true) == 0, "no zone yet");
    char small[16];
    CHECK(ma_text_over_ram(small, sizeof(small), &(ma_est_t){ .zones = 1, .ram = 1, .backend_all = 2 }, false, false) == sizeof(small) - 1, "short buffer");
}

/* audit L18: MAP mode with the store's figures (1M zones of 11 records: 1,151,936,064 image bytes measured): the counted bytes and the heap of a MAP-attached zone, the tables charged up to
 * store.tables.private_max, and the page cache the store needs against the RAM */
static ma_in_t mkmap(uint64_t zones, uint64_t limit, uint64_t ram) {
    ma_in_t in;
    memset(&in, 0, sizeof(in));
    in.zones = in.stored_zones = zones;
    in.stored_image_bytes = zones * 1151;
    in.store_mode = MA_STORE_MAP;
    in.limit = limit;
    in.ram = ram;
    in.fetch_conc = 16;
    return in;
}

static void test_map_ram(void) {
    char t[1400];
    ma_est_t e;
    /* 1M zones, memory-limit 1000M, 10 GB of RAM (the fix-B runs of the audit): 1,598 B counted per zone measured (image 1,152 + entry 446), heap 654 MB at 619,885 zones */
    ma_in_t in = mkmap(1000000, 1000ull << 20, 10ull << 30);
    ma_estimate(&in, &e);
    CHECK(e.avg_zone == 1151 + MA_MAP_ZONE_BASE && within(e.avg_zone, 1598, 3), "MAP counts %llu B a zone", (unsigned long long)e.avg_zone);
    CHECK(e.tables_charged == e.tables && e.tables == 200000000ull, "10 GB: private_max 320 MiB holds the 200 MB of tables (%llu)", (unsigned long long)e.tables_charged);
    CHECK(within(e.backend_limit, 70ull * 1048576 + 500000ull * MA_MAP_HEAP_ZONE, 5), "the heap: about 70 MB + 0.9 KB x the zones kept (%llu MB)", (unsigned long long)(e.backend_limit >> 20));
    CHECK(e.fit_pct >= 45 && e.fit_pct <= 55, "fit %u%% (the tables charged in full; 62%% were in memory with none private)", e.fit_pct);
    CHECK(!e.ram_short && e.store_pages == 200000000ull + 1000000ull * (1151 + MA_STORE_IMAGE_HDR) && e.ram_fit_zones == 1000000, "10 GB holds the 1.4 GB store: short %d", e.ram_short);
    CHECK(ma_text_ram(t, sizeof(t), &e) == 0 && t[0] == '\0', "no RAM line when it fits");
    ma_text_status(t, sizeof(t), &e);
    CHECK(strstr(t, " | ram: store_pages=1.3 GB need=") && strstr(t, "fit_zones=1000000 (100%) status=ok"), "status: %s", t);
    /* the same zones on a 1 GB VM (980 MB reported), the default limit 362M (audit L13: uniform queries paged in at 20-29 MB/s) */
    in = mkmap(1000000, 362ull << 20, 980ull << 20);
    ma_estimate(&in, &e);
    CHECK(e.tables_charged == MA_PRIV_MAX_MIN, "980 MB: the tables are charged up to 64 MiB (%llu)", (unsigned long long)e.tables_charged);
    CHECK(e.ram_short && e.ram_fit_zones > 10000 && e.ram_fit_zones < 20000, "1 GB: short %d, the pages of %llu zones fit", e.ram_short, (unsigned long long)e.ram_fit_zones);
    CHECK(e.ram_limit >= MA_DEFAULT_MIN && e.ram_limit < (362ull << 20) && e.ram_limit % MA_ROUND == 0, "the limit that keeps them: %llu MB", (unsigned long long)(e.ram_limit >> 20));
    size_t l = ma_text_ram(t, sizeof(t), &e);
    CHECK(l > 0 && strstr(t, "the RAM is too small for the zone store: queries for every one of the 1000000 zones read about 1.3 GB of the store's pages") &&
          strstr(t, "more than the 980 MB of RAM") && strstr(t, "memory-limit does not bound these pages"), "1 GB RAM line: %s", t);
    l = ma_text_advice(t, sizeof(t), &e);
    CHECK(l > 0 && strstr(t, "; but the RAM of this host holds the store's pages of only about"), "1 GB advice: %s", t);
    ma_text_status(t, sizeof(t), &e);
    CHECK(strstr(t, "status=short") != NULL, "status short: %s", t);
    char small[24];
    CHECK(ma_text_ram(small, sizeof(small), &e) == sizeof(small) - 1, "short buffer");
    /* 100,000 zones: 1 GB (the default 362M) and 512 MB (490 MB reported: 111M; audit L10 measured no page-ins) hold them */
    in = mkmap(100000, 362ull << 20, 980ull << 20);
    ma_estimate(&in, &e);
    CHECK(!e.ram_short && e.fit_pct == 100, "100k on 1 GB: short %d fit %u need %llu MB", e.ram_short, e.fit_pct, (unsigned long long)(e.ram_need >> 20));
    in = mkmap(100000, ma_default_limit(490ull << 20), 490ull << 20);
    ma_estimate(&in, &e);
    CHECK(!e.ram_short, "100k on 512 MB: need %llu MB of 490", (unsigned long long)(e.ram_need >> 20));
    /* memory-limit unlimited: every zone's heap beside the store's pages */
    in = mkmap(1000000, 0, 980ull << 20);
    ma_estimate(&in, &e);
    ma_text_status(t, sizeof(t), &e);
    CHECK(e.ram_short && e.ram_need == e.ram_need_all && strstr(t, "no memory-limit") && strstr(t, "status=short") && ma_text_ram(t, sizeof(t), &e) > 0 &&
          strstr(t, "(memory-limit unlimited)") == NULL && strstr(t, "at memory-limit unlimited"), "unlimited: %s", t);
    /* COPY mode and an unknown RAM: no page-cache figures */
    in = mkmap(1000000, 362ull << 20, 980ull << 20);
    in.store_mode = MA_STORE_COPY;
    ma_estimate(&in, &e);
    CHECK(!e.ram_short && e.ram_need == 0 && ma_text_ram(t, sizeof(t), &e) == 0, "COPY: no RAM line");
    in = mkmap(1000000, 362ull << 20, 0);
    ma_estimate(&in, &e);
    CHECK(!e.ram_short && e.ram_need == 0 && e.tables_charged == e.tables, "RAM not known: nothing, the tables charged in full");
    /* the records (karicheck db): MAP takes half of the heap-mode size as the image */
    ma_in_t r = mk(1000000, 11000000, 362ull << 20);
    r.store_mode = MA_STORE_MAP;
    r.ram = 980ull << 20;
    ma_estimate(&r, &e);
    CHECK(within(e.avg_zone, 1598, 5) && e.ram_short, "records, MAP: %llu B a zone, short %d", (unsigned long long)e.avg_zone, e.ram_short);
}

/* audit L18: the run-time warning when the Backend reads the store from the disk again and again (page faults) */
static void test_runtime_pagein(void) {
    char t[1400];
    ma_est_t e;
    ma_in_t ein = mkmap(1000000, 362ull << 20, 980ull << 20);
    ma_estimate(&ein, &e);
    const uint64_t sp = e.store_pages / MA_PAGE;                 /* more faults than this since the start: not a cold read */
    ma_rt_t st;
    memset(&st, 0, sizeof(st));
    ma_rt_in_t a = rt0(0);
    a.store = true;
    a.store_pages = e.store_pages;
    a.majflt = sp;
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    ma_rt_in_t b = a;
    b.now_ms = 10000;
    b.majflt = sp + 1850;                                         /* 185 faults a second (the thrash measured), no fetch load */
    int p = ma_rt_tick(&st, &b, &e, t, sizeof(t));
    CHECK(p == LOG_WARNING && strstr(t, "the zone store is read from the disk again and again: in the last 10 s the Backend had 1850 page faults that read from the disk (185/s") &&
          strstr(t, "a higher memory-limit does not help"), "faults alone: %d %s", p, t);
    /* a cold start: fewer faults since the start than the store has pages: only after MA_FAULT_WINDOWS windows in a row */
    memset(&st, 0, sizeof(st));
    ma_rt_in_t c = a;
    c.majflt = 0;
    ma_rt_tick(&st, &c, &e, t, sizeof(t));
    int said = 0, at = 0;
    for (int i = 1; i <= MA_FAULT_WINDOWS + 1; i++) {
        c.now_ms = i * 10000;
        c.majflt = (uint64_t)i * 1850;
        if (ma_rt_tick(&st, &c, &e, t, sizeof(t)) && !said) { said = 1; at = i; }
    }
    CHECK(said && at == MA_FAULT_WINDOWS && strstr(t, "6 windows of 10 s in a row"), "a cold start is said after %d windows only (at %d): %s", MA_FAULT_WINDOWS, at, t);
    /* a slow rate, or a scrub: nothing */
    memset(&st, 0, sizeof(st));
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    b.majflt = sp + 600;
    CHECK(ma_rt_tick(&st, &b, &e, t, sizeof(t)) == 0, "60 faults a second: below the mark");
    memset(&st, 0, sizeof(st));
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    b.majflt = sp + 1850;
    b.quiet = true;
    CHECK(ma_rt_tick(&st, &b, &e, t, sizeof(t)) == 0, "a scrub runs");
    b.quiet = false;
    /* with the overload warning: the faults are said and no higher memory-limit is asked for */
    memset(&st, 0, sizeof(st));
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    b.misses = 30000;
    b.park_timeout = 20;
    b.attaches = 25000;
    p = ma_rt_tick(&st, &b, &e, t, sizeof(t));
    CHECK(p == LOG_WARNING && strstr(t, "had to wait for a zone that was not in memory") && strstr(t, "; the Backend had 185 page faults a second that read the zone store from the disk") &&
          strstr(t, "set memory-limit to at least") == NULL, "overload and faults: %s", t);
    /* without them the old advice stays */
    memset(&st, 0, sizeof(st));
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    b.majflt = sp;
    p = ma_rt_tick(&st, &b, &e, t, sizeof(t));
    CHECK(p == LOG_WARNING && strstr(t, "set memory-limit to at least") && strstr(t, "from the disk") == NULL, "overload alone: %s", t);
    /* memory-limit unlimited: the faults are judged, the overload is not (every zone stays in memory) */
    ein.limit = 0;
    ma_estimate(&ein, &e);
    memset(&st, 0, sizeof(st));
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    p = ma_rt_tick(&st, &b, &e, t, sizeof(t));
    CHECK(p == 0, "unlimited, overload counters but no faults: nothing (%d %s)", p, t);
    memset(&st, 0, sizeof(st));
    ma_rt_tick(&st, &a, &e, t, sizeof(t));
    b.majflt = sp + 1850;
    p = ma_rt_tick(&st, &b, &e, t, sizeof(t));
    CHECK(p == LOG_WARNING && strstr(t, "the zone store is read from the disk again and again") && strstr(t, "(memory-limit unlimited)"), "unlimited, faults: %d %s", p, t);
}

int main(void) {
    test_map_ram();
    test_runtime_pagein();
    test_auto_pct();
    test_runtime_store();
    test_over_ram();
    test_default_limit();
    test_arc();
    test_w9_points();
    test_bases();
    test_levels();
    test_store_tables();
    test_format();
    test_texts();
    test_report_due();
    test_runtime();
    printf("test_mem_advice: %d checks, %d failed\n", g_run, g_fail);
    return g_fail ? 1 : 0;
}
