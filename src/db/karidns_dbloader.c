/*
 * karidns_dbloader.c - karidns-dbloader (beta design 1; milestone B3: the offline dump mode).
 *
 * Reads the PowerDNS 5.1 tables of one database through a driver (dns_db_driver.h), converts every zone with the
 * shared reader (dns_pdns_reader.h) and writes the KDB1 stream (dns_db_stream.h) the loader sends to the Backend:
 * HELLO, BATCH_BEGIN (startup), per zone ZONE_BEGIN / ZONE_IMAGE... / ZONE_END or ZONE_FAILED, BATCH_END.
 *
 *   karidns-dbloader --dump OUT --driver sqlite3 --database-file PATH [options]     (B3, this file)
 *   karidns-dbloader --dump OUT --driver postgresql --conninfo-file FILE [--schema NAME] [options]     (B10)
 *   karidns-dbloader -s FD                                                          (B4a: stream mode)
 *
 * Ordinary process code like the tools (malloc and file I/O are fine, no Capsicum in beta); what it reads from the
 * database is untrusted and is validated by the reader.  What it writes is untrusted for the Backend.
 *
 * Bulk path (design 5.1): one snapshot; list_zones; scan_records over all zones in domain_id order feeding
 * pdns_zone_add_record() zone by zone; metadata and the cryptokeys existence list are read once before.  With --zone
 * only that zone is read (scan_records(domain_id)).  Zones are written in domains.id order, so two runs on the same
 * database give the same bytes (the HELLO of a dump carries pid 0 for that reason).
 *
 * Diff reload (stream mode, B6a, design 5.1): the loader keeps the inventory of what the Backend has (view, name,
 * source id, serial, digest, from the Backend's INVENTORY and its ZONE_RESULTs).  A load is one snapshot in which
 * list_zones and the change log (karidns_changes) are read; a zone is read and converted when it is new, when its serial
 * differs, when the change log lists it, when the Backend rejected its last version, or when everything is compared (the
 * first load of a loader process, a change of sources, an unusable change log).  A converted zone whose digest is the one
 * the Backend has is not sent.  Zones the Backend has and the database no longer lists get a ZONE_DELETE.
 *
 * Auto reload (B9, design 6): the same diff, started by the loader itself; see the block before run_stream().  B10: a driver
 * with a socket to wait on (PostgreSQL LISTEN, wait_fd()) wakes the main loop at once; the others are polled by timer.
 *
 * Multi-server operation (B11, release plan 4.8, PostgreSQL only): reload requests written to karidns_reload_requests by a
 * management tool make every server reload, and each loader writes the outcome to karidns_server_status; see the block
 * "multi-server reload requests" before auto_send_status().
 *
 * The store protocol (0.7 WP7a, store design 5; the block "the store protocol" before run_view_once()): when the Backend's CONFIG asks for it the loader keeps
 * no inventory and no table of the zones.  Per view it holds a change-log cursor and the identity of its database (both kept by the Backend in its store and
 * sent back in CONFIG), follows the change log in pages (CHANGES) or lists every domain in pages (MANIFEST), and the Backend asks for the bodies it lacks
 * with FETCH_REQ.  The code above (inventory, plan_diff(), bulk sets, summaries) is the legacy protocol and is used when the flag is off, and for the one
 * thing the store protocol still needs from it: a source without karidns_zone_state or without karidns_changes is listed from the zone list (st_emit_listed()).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>
#include <unistd.h>
#include <getopt.h>
#include <stdarg.h>
#include <signal.h>
#include <poll.h>
#include <pthread.h>
#include "dns_thread_name.h"
#include <sched.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <ctype.h>
#include <time.h>
#include <syslog.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <pwd.h>
#include <limits.h>

#include "dns_db_driver.h"
#include "dns_db_stream.h"
#include "dns_db_checkproto.h"
#include "dns_utils.h"
#include "dns_diag.h"
#include "dns_pdns_reader.h"
#include "dns_zone_lint.h"
#include "dns_log.h"
#include "dns_said_once.h"
#undef syslog   /* vlg()'s fallback calls klog_syslog_text() (the KARIDNS_NOSYSLOG switch) itself; only the hook below is wanted from dns_log.h */

#ifndef KARIDNS_VERSION
#define KARIDNS_VERSION "dev"
#endif

enum { EXIT_OK = 0, EXIT_ZONES_FAILED = 1, EXIT_USAGE = 2, EXIT_ERROR = 3, EXIT_RETRY = 4,
       EXIT_AGAIN = 90 };   /* (inside the process only: run_view_once() asks run_view() to read the source again, see run_pool()) */

/* Messages.  Dump mode: stderr with the program prefix (the lines the dump tests expect).  Stream mode: syslog
 * (openlog() has LOG_PERROR, so a foreground server still shows them on stderr), each text starting with "[DB] " like the other components
 * of the server; with --log-stderr (how karidns starts the loader, batch 14) the lines go to stderr instead, "<N>[DB] text" with N the
 * syslog priority, and the supervisor forwards them to the `database` log category (dns_db_supervisor.c, child_logrd_*).  Stream mode never
 * writes both: a message is logged once.  syslog is the fallback when stderr cannot be written (the supervisor is gone). */
static bool g_stream_mode;
static bool g_log_stderr;                /* --log-stderr */
#define LG_LINE_MAX 500                  /* a line of the pipe is written with one write() of at most this many bytes: PIPE_BUF (512) keeps lines of the threads apart */
static _Atomic sig_atomic_t g_stop;      /* SIGTERM / SIGINT in stream mode (atomic: the fetch thread reads it too; a handler may store to a lock-free atomic) */
static _Atomic bool g_fetch_stop;          /* D1a: the main thread ends the fetch thread */
static _Atomic bool g_fetch_died;          /* D1a: the fetch thread ended by itself (the Backend closed or broke the fetch stream, or an error): the main thread exits so that the supervisor starts a loader with a new pair of streams */

/* B12, --check: every message of the run is a line of the check protocol (dns_db_checkproto.h) on g_chk_out; g_chk_zone / g_chk_id say
 * which zone the findings are about ("" / 0: the source).  The run is single threaded. */
static FILE *g_chk_out;
static unsigned g_chk_errors, g_chk_warnings;
static _Atomic uint64_t g_chk_records;                   /* 0.7 P-F: the records of the primary zones that were read (the `M` line: the memory the database needs, karicheck db) */
static char g_chk_zone[DNS_NAME_TEXT_SIZE + 16];
static int64_t g_chk_id;

/* one finding: level E W I O D, text of any bytes (cut at CHK_TEXT_MAX, escaped); code: the code of the zone check that found it (a fifth
 * field, dns_diag_codes.h), DC_NONE for a finding of the loader itself */
static void chk_line_coded(char level, dns_diag_code_t code, const char *text) {
    char zone[4 * DNS_NAME_TEXT_SIZE + 4], body[4 * CHK_TEXT_MAX + 8];
    size_t tl = strlen(text);
    bool cut = false;
    if (level == 'E') g_chk_errors++;
    else if (level == 'W') g_chk_warnings++;
    chk_escape(g_chk_zone, strlen(g_chk_zone), zone, sizeof(zone), NULL);
    chk_escape(text, tl > CHK_TEXT_MAX ? CHK_TEXT_MAX : tl, body, sizeof(body), &cut);
    fprintf(g_chk_out, "%c\t%s\t%lld\t%s%s", level, zone, (long long)g_chk_id, body, tl > CHK_TEXT_MAX || cut ? "..." : "");
    if (code != DC_NONE) fprintf(g_chk_out, "\t%s", dns_diag_code_name(code));
    fputc('\n', g_chk_out);
}

static void chk_line(char level, const char *text) {
    chk_line_coded(level, DC_NONE, text);
}

static void chk_linef(char level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void chk_linef(char level, const char *fmt, ...) {
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    chk_line(level, msg);
}

/* 0.7 M2: the debug level in force: --debug at the start, then DEBUG from the Backend (KDB1).  Messages of lgd() up to it are written. */
static _Atomic int g_debug;

/* level 0: a message at prio; level 1..99: a debug message (prio LOG_DEBUG), "<7:L>" on the pipe */
static void vlg(int prio, int level, const char *fmt, va_list ap) __attribute__((format(printf, 3, 0)));
static void vlg(int prio, int level, const char *fmt, va_list ap) {
    char msg[1024];
    vsnprintf(msg, sizeof(msg), fmt, ap);
    if (g_chk_out) {
        chk_line(prio <= LOG_ERR ? 'E' : prio == LOG_WARNING ? 'W' : 'I', msg);
    } else if (g_stream_mode) {
        /* the text can carry names read from the database: no control character may start a line of its own */
        for (char *p = msg; *p; p++)
            if ((unsigned char)*p < 0x20 || *p == 0x7f) *p = '?';
        if (g_log_stderr) {
            char line[LG_LINE_MAX + 1];
            int n = level > 0 ? snprintf(line, sizeof(line) - 1, "<7:%d>[DB] %s", level, msg)
                              : snprintf(line, sizeof(line) - 1, "<%d>[DB] %s", prio & LOG_PRIMASK, msg);
            if (n < 0) n = 0;
            if ((size_t)n > sizeof(line) - 2) {                      /* cut, and say so */
                n = (int)sizeof(line) - 2;
                memcpy(line + n - 3, "...", 3);
            }
            line[n++] = '\n';
            ssize_t w;
            do {
                w = write(STDERR_FILENO, line, (size_t)n);
            } while (w < 0 && errno == EINTR);
            if (w == n) return;
        }
        char sl[sizeof(msg) + 8];
        snprintf(sl, sizeof(sl), "[DB] %s", msg);
        klog_syslog_text(prio, sl);         /* syslog(3), or stderr only with KARIDNS_NOSYSLOG=1 */
    } else {
        fprintf(stderr, "karidns-dbloader: %s\n", msg);
    }
}

static void lg(int prio, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void lg(int prio, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vlg(prio, 0, fmt, ap);
    va_end(ap);
}

/* The server error code of a message (dns_error_codes.h), only where the message is a line of the server's log ("[DB] (code) text"): the check
 * protocol and the messages of a run by hand have none. */
static const char *server_code(const char *code) { return g_stream_mode && !g_chk_out ? code : ""; }

/* 0.7 M4: with --log-stderr the messages of the shared code (dns_presigned.c, the zone parser: syslog() through dns_log.h kdns_syslog()) take
 * the pipe as lg()'s do, so that the supervisor logs them in the `database` category; they used to go to the system log, past the logging
 * statement.  Installed in stream mode with --log-stderr only: dump and check mode keep their output as it is. */
static void loader_klog_hook(int cat, int prio, const char *fmt, va_list ap, int saved_errno) {
    (void)cat;
    char msg[1024];
    klog_vformat(msg, sizeof(msg), fmt, ap, saved_errno);
    lg(prio, "%s", msg);
}

/* A message at debug level `level` (1..99, BIND's convention: 1 a decision, 2 the steps of a longer operation; docs/karidns.md), written only
 * while the level in force is at least that (never in check mode: its output is the check protocol).  Never a credential: no conninfo, no
 * password, no driver error text (a libpq message can repeat parts of the connection string). */
static void lgd(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void lgd(int level, const char *fmt, ...) {
    if (g_chk_out || level > atomic_load_explicit(&g_debug, memory_order_relaxed)) return;
    va_list ap;
    va_start(ap, fmt);
    vlg(LOG_DEBUG, level, fmt, ap);
    va_end(ap);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* drivers compiled in                                                                                          */
/* ------------------------------------------------------------------------------------------------------------- */

static const db_driver_t *const k_drivers[] = {
#ifdef KARIDNS_DB_SQLITE3
    &db_driver_sqlite3,
#endif
#ifdef KARIDNS_DB_POSTGRESQL
    &db_driver_postgresql,
#endif
    NULL
};

static const db_driver_t *driver_find(const char *name) {
    for (size_t i = 0; k_drivers[i]; i++)
        if (strcmp(k_drivers[i]->name, name) == 0) return k_drivers[i];
    return NULL;
}

static void drivers_list(char *out, size_t cap) {
    out[0] = '\0';
    for (size_t i = 0; k_drivers[i]; i++) {
        size_t l = strlen(out);
        snprintf(out + l, cap - l, "%s%s", i ? ", " : "", k_drivers[i]->name);
    }
    if (!out[0]) snprintf(out, cap, "none");
}

/* ------------------------------------------------------------------------------------------------------------- */
/* loader state                                                                                                   */
/* ------------------------------------------------------------------------------------------------------------- */

/* D1a step 6: the apex of a zone whose summary is sent: what the Backend answers an SOA question from while the zone is out of memory.  data: the SOA's
 * MNAME NUL RNAME NUL the NS targets separated by LF NUL (canonical absolute names), then glue_len octets of glue (the records of tag 21 of ZONE_BEGIN:
 * the addresses of the NS targets inside the zone), then naddr_len octets of the addresses of the NS targets outside the zone (tag 22: records of ns index u8 |
 * type u8 | address, found in the database by name, for the NOTIFY the Backend sends while the zone is out of memory) */
typedef struct lapex { uint32_t minimum, soa_ttl, ns_ttl; uint16_t glue_len, naddr_len; char data[]; } lapex_t;
static const char *lapex_rname(const lapex_t *a) { return a->data + strlen(a->data) + 1; }
static const char *lapex_ns(const lapex_t *a) { const char *r = lapex_rname(a); return r + strlen(r) + 1; }
static const uint8_t *lapex_glue(const lapex_t *a) { const char *n = lapex_ns(a); return (const uint8_t *)n + strlen(n) + 1; }
static const uint8_t *lapex_naddr(const lapex_t *a) { return lapex_glue(a) + a->glue_len; }

typedef struct {
    int64_t id;
    char *name;
    char *type;
    char *master;                     /* domains.master (SLAVE / CONSUMER: the masters), NULL if NULL */
    lapex_t *apex;                    /* D1a step 6: NULL = none (not read, not usable, or the zone has location / time attributes) */
    char *canon;                      /* stream mode: the canonical absolute name, NULL if the name is unusable */
    uint32_t serial;                  /* serial of the enabled apex SOA */
    bool has_serial;
    bool has_timers;                  /* D1a: the refresh / retry / expire of that SOA (for the summary of a fetch) */
    uint32_t t_refresh, t_retry, t_expire;
    bool want;                        /* stream mode: read and convert this zone in this load */
    bool changed;                     /* the change log names the zone */
    bool summary;                     /* D1a milestone 4: send the summary (settings, serial, SOA timers) instead of the zone: the Backend does not keep its data */
    bool sigwait;                     /* 0.7 signer-wait, a body of the fetch stream: the zone waits for the signer in the snapshot it is read in (ZONE_BEGIN KDB_ZF_SIGNER_WAIT) */
    bool g_ok;                       /* stream mode: the Backend has a version of the zone it did not reject (digest gate) ... */
    int64_t g_source;                 /* ... with this source id, serial and digest (copied from the inventory by plan_diff(), */
    uint32_t g_serial;                /* so that the conversion threads never read the inventory) */
    uint8_t g_digest[KDB_DIGEST_LEN];
    char *bad;                        /* a cell of the zone in a list of many zones is no value (dns_db_driver.h, bad rows): the reason the zone is refused with; NULL: none */
    uint32_t bidx;                    /* a batch of fetch requests (x->fb): the request this zone answers, 1-based (0 = none: the request of x->fetch_req) */
} zinfo_t;
typedef struct { int64_t domain_id; char *kind; char *content; bool bad; } meta_t;      /* bad: content is why the row is no value */
typedef struct { meta_t *v; size_t n, cap; bool oom; } mset_t;

/* 0.8 A10: a catalog producer zone (domains.type PRODUCER) read for this load: the catalog made from its rows and its members (pdns_catalog_t), or why it cannot be made */
typedef struct lprod { int64_t id; pdns_catalog_t *cat; char *err; } lprod_t;

/* ---- B8: the rows of karidns_record_tags / karidns_record_tinydns / karidns_zone_tagdefs (design 3.7) ----
 * Copies, in scan order (domain_id ascending; within a domain the order of the table's scan).  A bulk load keeps the rows of every
 * zone (x->ext, read only while the conversion threads run); a one-zone read fills the worker's own set. */
typedef struct { int64_t domain_id, record_id; char *loc, *ecs; bool bad; } xtag_t;                     /* bad: loc (xdef_t: tag) is why the row is no value */
typedef struct { int64_t domain_id, record_id; bool ttd_null; int64_t ttd; char *loc; bool countdown, bad; } xtd_t;
typedef struct { int64_t domain_id; char *kind, *tag, *cidr; bool bad; } xdef_t;
typedef struct {
    xtag_t *tags; size_t nt, ct;
    xtd_t *td; size_t nd, cd;
    xdef_t *defs; size_t ng, cg;
    bool oom;
} eset_t;

static bool eset_grow(void **v, size_t *cap, size_t n, size_t esz) {
    if (n < *cap) return true;
    size_t nc = *cap ? *cap * 2 : 64;
    if (nc > SIZE_MAX / esz) return false;
    void *nv = realloc(*v, nc * esz);
    if (!nv) return false;
    *v = nv;
    *cap = nc;
    return true;
}

static char *dup_or_null(const char *s, bool *oom) {
    if (!s) return NULL;
    char *d = strdup(s);
    if (!d) *oom = true;
    return d;
}

static int eset_tags_cb(void *ud, int64_t did, const db_tag_row_t *r) {
    eset_t *e = ud;
    if (!eset_grow((void **)&e->tags, &e->ct, e->nt, sizeof(*e->tags))) return e->oom = true;
    xtag_t *t = &e->tags[e->nt];
    t->domain_id = did;
    t->record_id = r->record_id;
    t->bad = r->bad != NULL;
    t->loc = dup_or_null(r->bad ? r->bad : r->location_tag, &e->oom);
    t->ecs = dup_or_null(r->ecs_tag, &e->oom);
    if (e->oom) {
        free(t->loc);
        free(t->ecs);
        return 1;
    }
    e->nt++;
    return 0;
}

static int eset_td_cb(void *ud, int64_t did, const db_tinydns_row_t *r) {
    eset_t *e = ud;
    if (!eset_grow((void **)&e->td, &e->cd, e->nd, sizeof(*e->td))) return e->oom = true;
    xtd_t *t = &e->td[e->nd];
    t->domain_id = did;
    t->record_id = r->record_id;
    t->ttd_null = r->ttd_null;
    t->ttd = r->ttd;
    t->countdown = r->countdown;
    t->bad = r->bad != NULL;
    t->loc = dup_or_null(r->bad ? r->bad : r->loc, &e->oom);
    if (e->oom) return 1;
    e->nd++;
    return 0;
}

static int eset_def_cb(void *ud, int64_t did, const db_tagdef_row_t *r) {
    eset_t *e = ud;
    if (!eset_grow((void **)&e->defs, &e->cg, e->ng, sizeof(*e->defs))) return e->oom = true;
    xdef_t *t = &e->defs[e->ng];
    t->domain_id = did;
    t->kind = dup_or_null(r->kind, &e->oom);
    t->bad = r->bad != NULL;
    t->tag = dup_or_null(r->bad ? r->bad : r->tag, &e->oom);
    t->cidr = dup_or_null(r->cidr, &e->oom);
    if (e->oom) {
        free(t->kind);
        free(t->tag);
        free(t->cidr);
        return 1;
    }
    e->ng++;
    return 0;
}

static void eset_reset(eset_t *e) {
    for (size_t i = 0; i < e->nt; i++) {
        free(e->tags[i].loc);
        free(e->tags[i].ecs);
    }
    for (size_t i = 0; i < e->nd; i++) free(e->td[i].loc);
    for (size_t i = 0; i < e->ng; i++) {
        free(e->defs[i].kind);
        free(e->defs[i].tag);
        free(e->defs[i].cidr);
    }
    e->nt = e->nd = e->ng = 0;
    e->oom = false;
}

static void eset_free(eset_t *e) {
    eset_reset(e);
    free(e->tags);
    free(e->td);
    free(e->defs);
    memset(e, 0, sizeof(*e));
}

/* read the rows of one domain (id) or of every domain (NULL) into e; the driver's return value */
static int eset_load(const db_driver_t *drv, db_conn_t *conn, const int64_t *id, eset_t *e) {
    db_ext_sink_t sink = { eset_tags_cb, eset_td_cb, eset_def_cb, e };
    return drv->scan_ext(conn, id, &sink);
}

/* first row of the vector with domain_id >= id (the three row types all start with domain_id) */
#define ESET_LOWER(NAME, TYPE)                                                                         \
    static size_t NAME(const TYPE *v, size_t n, int64_t id) {                                          \
        size_t lo = 0, hi = n;                                                                         \
        while (lo < hi) {                                                                              \
            size_t mid = lo + (hi - lo) / 2;                                                           \
            if (v[mid].domain_id < id) lo = mid + 1;                                                   \
            else hi = mid;                                                                             \
        }                                                                                              \
        return lo;                                                                                     \
    }
ESET_LOWER(eset_lower_tags, xtag_t)
ESET_LOWER(eset_lower_td, xtd_t)
ESET_LOWER(eset_lower_defs, xdef_t)

/* the rows of zone `id` into the reader; the reader checks them (a bad row fails the zone at pdns_zone_finish()) */
/* NULL, or why a row of the zone is no value (the zone is refused) */
static const char *eset_feed(const eset_t *e, int64_t id, pdns_zone_t *z) {
    for (size_t i = eset_lower_tags(e->tags, e->nt, id); i < e->nt && e->tags[i].domain_id == id && !z->failed; i++) {
        if (e->tags[i].bad) return e->tags[i].loc;
        db_tag_row_t r = { e->tags[i].record_id, e->tags[i].loc, e->tags[i].ecs, NULL };
        pdns_zone_add_tags(z, &r);
    }
    for (size_t i = eset_lower_td(e->td, e->nd, id); i < e->nd && e->td[i].domain_id == id && !z->failed; i++) {
        if (e->td[i].bad) return e->td[i].loc;
        db_tinydns_row_t r = { e->td[i].record_id, e->td[i].ttd_null, e->td[i].ttd, e->td[i].loc, e->td[i].countdown, NULL };
        pdns_zone_add_tinydns(z, &r);
    }
    for (size_t i = eset_lower_defs(e->defs, e->ng, id); i < e->ng && e->defs[i].domain_id == id && !z->failed; i++) {
        if (e->defs[i].bad) return e->defs[i].tag;
        db_tagdef_row_t r = { e->defs[i].kind, e->defs[i].tag, e->defs[i].cidr, NULL };
        pdns_zone_add_tagdef(z, &r);
    }
    return NULL;
}


/* What the Backend has (stream mode): one entry per (view, zone name), filled from the Backend's INVENTORY and kept up
 * to date from its ZONE_RESULTs.  A version that was sent but not answered yet is "pending". */
typedef struct inv_ent {
    struct inv_ent *next;
    uint32_t hash;
    uint16_t vslot;                   /* index into lio.vnames: the view, by name (view indexes move when the views change) */
    bool known;                       /* the Backend has a version (source_id, serial, digest) */
    bool resident;                    /* D1a: the Backend has the data of the zone in memory (false: only its entry in the directory; the digest is then zero) */
    bool dirty;                       /* the last version offered was rejected / unreadable: offer the zone again */
    bool refused;                     /* 0.8: a version was refused and the Backend has none (not known): it answers the zone as refused, so it is told when the zone is gone */
    bool fetched;                     /* D1a: a fetch of the zone was served since the load began: which version came last nobody knows */
    bool has_pend;
    bool p_changed;                   /* what was sent went out because the change log names the zone */
    uint64_t changed_at;              /* g_change_seq when the zone was last sent for that reason: a fetch that began before may have read what was there before the change */
    bool p_resident;                  /* what was sent is the zone with its data (false: a summary) */
    uint32_t mark;                    /* generation of the diff that saw the zone in the database */
    int64_t source_id, p_source_id;
    uint32_t serial, p_serial;
    uint8_t digest[KDB_DIGEST_LEN], p_digest[KDB_DIGEST_LEN];
    char name[];
} inv_ent_t;

typedef struct { inv_ent_t **tab; size_t nb, count; } inv_t;

/* per source (view name): the change log position of the last complete load, and (B9) the state of its auto reload */
#define AUTO_ERRLEN 160
#define VS_NONAME_MAX KDB_NONAME_MAX
#define VS_BAD_MAX 64
#define SV_NEW 255                           /* 0.8: struct sv: the Backend was not asked yet */
#define SV_MAX 4096                          /* 0.8: zones on that list; more is a look at every zone */
#define SV_OK 64                             /* 0.8: vstate_t.sv_ok */
#define SV_PAUSE_MS 50                       /* 0.8: the first pause between two questions about the same zones (it doubles, up to poll-interval) */
#define COV_XIDS 8                           /* vstate_t.cov: the transactions above the cursor one entry keeps; more are not covered (the zone may be listed) */
typedef struct {
    uint64_t seq;
    bool seq_valid;
    bool nolog_warned;
    /* B9, auto reload: one persistent connection that only asks PRAGMA data_version (and the end of the change log);
     * the loads read through connections of their own.  Times are CLOCK_MONOTONIC milliseconds, 0 = not set. */
    const db_driver_t *pdrv;
    db_conn_t *pconn;
    bool has_changes;                    /* the database has karidns_changes (else: detection by data_version, zones compared by serial) */
    bool dv_valid;
    uint64_t dv;                         /* the last data_version seen */
    bool opened_once, nolog_auto_warned;
    bool need_full;                      /* the next auto load compares every zone (the database file was replaced, or a batch was lost that the change log does not say again: do_load()) */
    int64_t next_poll, flush_at, open_retry_at;
    uint32_t pending;                    /* changes seen in the log, not applied yet */
    int64_t last_poll;                   /* wall clock seconds, 0 = never */
    char perr[AUTO_ERRLEN], lerr[AUTO_ERRLEN];   /* last poll error, last load error ("" = none) */
    /* 0.6.0 item C (signer-wait): the zones with the metadata X-KARIDNS-SIGNER=1 that changed (the change log, or a serial that moved) and were not reloaded
     * because of it; they wait for the signer's reload request.  Sorted by domain id; `dbstatus` shows how many and the first few names. */
    struct sigw { int64_t id; char *name; int64_t since; uint64_t mark; int64_t old_since; uint64_t gen, at, old_gen, old_at; } *sigw;      /* since: when it began to wait (CLOCK_MONOTONIC ms; 0.7: a WARNING when
                                          * the signer keeps a zone waiting, sigw_stuck_check()); mark: the pass that held it (sigw_pass); gen, at: the version that waits first (0: not known); old_*: the same of the
                                          * first wait since a new version was installed, as far as is known (sigw_was) */
    size_t nsigw;                        /* (entries, the dead ones included: sigw_clean() first where only the live ones are wanted) */
    size_t sigw_dead;                    /* review of 2026-12-11 R1-2: entries that sigw_del() let go (name NULL, id kept so that the order stays); compacted at once by sigw_clean() or when they are half of the list */
    /* 0.8: the zones that reload requests asked for and whose version is not known to be installed at the Backend (sv_*(), below), by domain id.  gen, at: the version (stamped; without: what the Backend has
     * recorded); force: read again whatever the stamp says; state: KDB_SV_*, or SV_NEW; seen: the Backend has said that it knows the zone; named: a request named it (else a look at every zone found it) */
    struct sv { int64_t id; uint64_t gen, at; char *name, *why; uint8_t state; bool stamped, force, seen, named; } *sv;
    size_t nsv, csv, sv_at;              /* sv_at: where the next question goes on in the list */
    bool sv_scan, sv_full, sv_force, sv_moved;   /* sv_scan: every zone is to be looked at, from sv_pos on (sv_full: when the list has room again); sv_moved: something changed in this round of questions */
    uint32_t sv_pos, sv_epoch;           /* sv_epoch: counts the looks at every zone that began */
    int64_t sv_id;                       /* (without SERVED_ASK) as sv_pos: the last domain id of sigw that was taken */
    unsigned sv_tries;
    int64_t sv_next;                     /* the next question (CLOCK_MONOTONIC ms) */
    struct { int64_t id; char *name; } sv_ok[SV_OK];      /* the named zones that were found installed last: said while the row cannot name every zone that is not (sv_text()) */
    unsigned sv_nok;
    size_t sigw_at;                      /* 0.8: where the next look at the signer's state begins in the list (sigw_look()) */
    uint64_t sigw_pass;                  /* 0.7: counts the passes that hold zones (a source without a change log keeps on the list only what its last pass held, st_emit_listed()) */
    int64_t sigw_warned;                 /* (CLOCK_MONOTONIC ms) the last of those warnings */
    /* 0.8: the zones that were let go because the signer had signed them, by domain id, for as long as the time of that warning.  A zone that changes again before the server has read the signed version waits again,
     * and the server still has the old one: the wait goes on where it was (old_*).  Whether something was installed in between is asked before the warning (sk_run()).  left 0: taken */
    struct sigwas { int64_t id, left, since; uint64_t gen, at; } *was;
    size_t nwas, cwas, was_dead;
    int64_t was_next;                    /* the next look for those that are too old */
    bool sk_on;                          /* the questions of sk_run() are under way */
    int64_t sk_id;                       /* ... asked up to this domain id */
    size_t sk_n;                         /* the zones that were found on an old version, the longest and since when */
    int64_t sk_since;
    char sk_name[100];
    /* A one-zone reload (a reload request, karictl reload <zone>) reads a signer zone as it is, up to the change log position m (the cursor of changes_max() in its
     * snapshot).  The rows of that zone up to m are in what it read; when the poll of the auto reload reaches them later they are not a change of the zone, and the
     * zone must not go back on the list above.  One entry per zone of the signer that was reloaded so; sorted by domain id.  PostgreSQL (0.7, CI flake row 19): m is the
     * xmin of the snapshot, and the snapshot also saw transactions above it that committed after an older one began (the other worker of the signer): x[0 .. nx)
     * are those of the zone (changes_cover()), the rows of the zone it read above m. */
    struct cov { int64_t id; uint64_t m; uint8_t nx; uint64_t x[COV_XIDS]; } *cov;
    size_t ncov;
    /* 0.7 WP7a (the store protocol): the identity of the database `seq` belongs to; whether the Backend's cursor (CONFIG) was looked at; a source without a change log
     * that is listed again at every change is not listed before hold_until (decision D3: ten times the last pass above 100,000 zones) */
    uint8_t ident[KDB_IDENT_MAX];
    uint8_t ident_len;
    bool st_init, plain_warned;
    bool prod_primed;                    /* 0.8 A10: the catalog producers of this source are known to this process (producers_prime()) */
    int64_t hold_until;
    db_change_pos_t chpos;               /* the position of the last drain of the change log (st_drain()): its cursor and, PostgreSQL, what it delivered (external audit F-50) */
    /* (the store protocol) the domains that were met with a name that is no value (the first VS_NONAME_MAX).  A manifest entry and an upsert need a name, so such a zone cannot be told to the Backend.
     * noname_owed: the last pass met one and was ended as one that is not complete (nothing was deleted): when none is left, every zone is listed again (store_view()).  While one is left the Backend is
     * given no cursor to keep, so that a loader that starts again meets it again; and a one-zone reload of a name that is not found deletes nothing (st_emit_listed()) */
    int64_t noname[VS_NONAME_MAX];
    unsigned n_noname;
    bool noname_more;                    /* ... and there were more than it holds */
    bool noname_owed;
    /* every name could be read (one_unreadable(), a scan of `domains`) when the change log ended there and the file was this one: true until something is written.  pos 0: not known */
    struct { uint64_t pos; int64_t schema; dev_t dev; ino_t ino; time_t mtime; off_t size; } names_ok;
    /* what was said in the log of the zones whose rows have a cell that is no value: once for each zone and reason (st_bad_note()) */
    struct { int64_t id; uint32_t h; bool seen; } bad_said[VS_BAD_MAX];      /* (seen: by the pass that goes on, st_bad_sweep()) */
    unsigned n_bad_said;
    char pepoch[24];                     /* `store none`: the life of the server (server_epoch()) seq was taken under ("" = none: a full compare) */
} vstate_t;

struct idset;
typedef struct {
    const db_driver_t *drv;
    db_conn_t *conn;
    FILE *out;
    bool io_error;
    uint16_t view;
    pdns_opts_t opts;
    /* zone list */
    zinfo_t *zones;
    size_t nz, zcap;
    const char *only_name;            /* list only this zone (--zone, or a one-zone reload request) */
    /* bulk scan: the metadata of every zone (sorted by domain_id); the zones with cryptokeys */
    mset_t meta;
    int64_t *keys;
    size_t nk, kcap;
    bool has_ext;                     /* B8: the source has the extension tables (check_schema) */
    eset_t ext;                       /* B8: bulk scan: their rows for every zone (sorted by domain_id) */
    /* B6b: the zones to read (positions in zones[], ascending), the conversion threads, the view mapping */
    size_t *wl;
    size_t nwl;
    uint32_t nthreads;                /* loader-threads: 1..16 */
    const char *map_view;             /* non-NULL: keep only the zones karidns_domain_views maps to this view (D6) */
    bool map_logged;                  /* the mapping rows naming unknown views were logged in this batch */
    /* results */
    uint32_t n_zones, n_failed;       /* ZONE_END / ZONE_FAILED messages written */
    uint32_t n_unwritten;             /* failed zones whose name cannot be written to the stream */
    bool oom;
    kdb_enc_t enc;
    /* stream mode (-s FD, B4a); all zero in dump mode, so a ctx_t made by memset() is a dump context */
    struct lio *io;                   /* non-NULL: write to the socket (io->fd) instead of x->out */
    /* D1a, the fetch thread (second stream): one zone for one FETCH_REQ, no batch, no inventory, no results.  Every ZONE_BEGIN and ZONE_FAILED
     * carries the request id; with fetch_summary the zone is not read, only its summary is sent. */
    bool fetch;
    char fetch_name[DNS_NAME_TEXT_SIZE];     /* fetch worker: the name of the (first) request, for the log */
    bool fetch_lookup;                /* 0.7: the request is a lookup of a name (FETCH_REQ mode KDB_FETCH_LOOKUP or KDB_FETCH_LOOKUP_FULL): lookup_run() instead of the zone */
    bool lk_full;                     /* ... mode KDB_FETCH_LOOKUP_FULL: the body of the zone that is found follows the answer (fetch_one() reads it, as for the request of that zone, with the same request id) */
    bool lk_found;                    /* ... lookup_run() found a zone: its domains.id and canonical name */
    int64_t lk_id;
    char lk_name[DNS_NAME_TEXT_SIZE];
    /* 0.6.2, a worker of the fetch pool: the connection kept between requests, and what it was opened on.  Opening a SQLite3 connection took
     * about 1.9 ms of the 2.4 ms of a fetch (the first connection to a WAL file: the -shm and -wal files, the locks, the schema), which held a
     * worker at about 400 zones/s.  Each request has its own snapshot; check_schema is repeated after FETCH_SCHEMA_RECHECK_MS only (keep_si).  Kept only for the same driver and source, and
     * for SQLite3 only while the file is the one that was opened (keep_dev / keep_ino); a kept connection that fails its first statement is
     * opened again once. */
    db_conn_t *keep;
    const db_driver_t *keep_drv;
    char keep_key[1100];
    dev_t keep_dev;
    ino_t keep_ino;
    /* B2 (0.7): what check_schema() said about the kept connection, and when.  A fetch reuses it instead of checking the schema again for every
     * request (SQLite3: a dozen PRAGMA table_info parses; PostgreSQL: four round trips); it is looked at again after FETCH_SCHEMA_RECHECK_MS
     * (a migration of a running database is noticed then), and never kept across a new connection. */
    db_schema_info_t keep_si;
    int64_t keep_si_at;
    bool keep_si_ok;
    bool fetch_bg;                    /* 0.7: the request being served is of the background class (KDB_FETCH_PRIO_BACKGROUND: the fill, the reconcile): its reads are counted apart (fr_note()) */
    bool fetch_summary;
    const char *ref_vname;            /* the view of the request being served, for the log (lg_refused()) */
    uint64_t fetch_change_seq;        /* g_change_seq before the read of the request began (fev_push()) */
    const char *fetch_vname;          /* D1a: the view of the request being served (the fetch thread tells the inventory what it served) */
    bool dir_only;                    /* D1a milestone 4: CONFIG dir_only (memory-limit): zones the Backend has no data of are sent as summaries */
    /* loader-threads > 1: the position of the change log in this thread's snapshot (pos_valid: the driver has an exact one, SQLite3).  The workers' snapshots are
     * later than this one; when the position of any of them differs, a commit came in between and the zones would be a mix of two commits: run_pool() asks
     * run_view() to read the source again (pool_retry_ok: while the tries last; the last one goes on and logs it). */
    bool pos_valid, pool_retry_ok;
    uint64_t pos_m;
    uint64_t fetch_req;
    int64_t fetch_source_id;          /* 0.7 WP7a: the domains.id the Backend asked for (FETCH_REQ tag 8), 0 = any */
    bool fetch_has_serial;            /* 0.8 A10: FETCH_REQ tag 10, the SOA serial of the version the Backend has (a catalog producer goes on from it) */
    uint32_t fetch_have_serial;
    struct fbatch *fb;                /* 0.7: several queued requests read together (fetch_batch()); NULL = one request, as fetch_one() */
    bool store_proto, store_full;     /* 0.7 WP7a: the store protocol is on for this load; a full pass was asked for (reload -force) */
    int64_t list_t0;                  /* (CLOCK_MONOTONIC ms) when run_view_once() began to read the zone list: a plain pass of a source without a change log is timed from it (D3) */
    db_change_pos_t plan_pos;         /* the legacy protocol: the position of the change-log read of plan_diff() (F-50), kept in vstate_t.chpos when the load completes */
    char plan_epoch[24];              /* ... and the life of the server it was read under, kept in vstate_t.pepoch */
    bool plan_pos_ok;                 /* ... it was read (no error, no gap) */
    struct {                          /* the pass / drain being sent (st_* functions) */
        bool msg_open, fail, sent_changes;
        int dberr;
        uint32_t page;
        uint32_t msg_n;               /* the entries of the open MANIFEST / CHANGES message (st_man_add(), st_ch_add() end it at ST_PAGE or ST_MSG_BYTES) */
        uint64_t ch_cursor;           /* the cursor a CHANGES message that st_ch_add() ends early carries (last = 0: the cursor the drain started from) */
        uint64_t entries, skipped, unmapped, orphans;
        uint8_t ident[KDB_IDENT_MAX];
        uint8_t ident_len;
        char epoch[24];               /* the life of the server the identity above was made with (server_epoch()) */
        char skip_names[3][192];
        unsigned nskip_names;
        const struct idset *w;        /* 0.7 signer-wait (d): the first load after a start, or a pass of an auto batch: the zones the signer's state says wait (signer_wait_set()): their entries carry KDB_EF_HOLD */
        bool w_read;                  /* 0.7: the wait set above was read for this load (w may be NULL: none waits) */
        const struct idset *sig;      /* ... and the zones with the metadata X-KARIDNS-SIGNER=1 then (signer_zones()); sig_known false: the driver cannot list them */
        bool sig_known;
        uint32_t noname;              /* this pass: the domains whose name is no value (vstate_t.noname) */
        bool bad_change;              /* the gap of the drain is a row of the change log that names no zone */
        bool bad_more;                /* said in this load that more zones have bad cells than vstate_t.bad_said holds */
        struct st_pend *pend;         /* the entries put off until the wait set is read again (st_pend_flush()) */
        struct st_late { int64_t id; bool force; bool prime; } *late;      /* 0.8 A10: the catalog producers whose entries wait until the page that found them is over (their stamp reads the members: st_late_flush()) */
        size_t nlate, clate;
        size_t npend, cpend;
    } st;
    uint64_t batch_id;
    uint8_t batch_kind;
    bool one_view;                    /* the batch looks at one view only */
    uint64_t change_seq;
    bool batch_open;                  /* BATCH_BEGIN sent, BATCH_END not yet */
    /* diff reload (B6a) */
    uint64_t req_id;                  /* the RELOAD_REQ this batch answers, 0 = none (BATCH_BEGIN tag 4) */
    bool force;                       /* read and send the zone even when the Backend has this exact version */
    bool refused;                     /* 0.8: a reload of one zone that the Backend refused: read with its data, also when the Backend has its summary only */
    bool reconcile;                   /* compare every zone (digest) instead of trusting serials and the change log */
    bool fetch_sigw;                  /* 0.7 signer-wait, the fetch stream: the store protocol and signer-wait are on (the fetch's own copy of the configuration): run_view() marks the bodies */
    bool hold_one;                    /* 0.8: a reload of one zone (a request, a row of karidns_reload_requests) holds a version that waits for the signer: signer-wait and auto-reload are on, no `force` */
    bool hold_all;                    /* 0.8: a diff of this view holds the zones that wait for the signer: a reload of every zone without -force (with signer-wait and auto-reload), or sigw_keep */
    bool whole_force;                 /* 0.8: ... it was `reload -force` (x->force says so with the store protocol only) */
    bool sigw_keep;                   /* 0.7 signer-wait: a diff of everything that only stands for one-zone reload requests that overflowed (more than RW_ZONES / LREQ_MAX, a gap in the
                                       * requests): the zones the signer's state says wait stay held, as at a start; the others are read as they are */
    bool sig_set;                     /* 0.7 signer-wait (d): this load says which zones wait for the signer (a reconcile of every view): BATCH_END KDB_BEF_SIGNER_SET when every view was read */
    bool view_err;                    /* 0.8 K6: a view could not be read for this load: BATCH_END KDB_BEF_VIEW_ERR (the Backend's start does not end with it) */
    uint16_t vslot;                   /* the view being read (lio.vnames) */
    int bulk_threshold;               /* percent of the zones of a source above which one bulk scan beats one query per zone */
    int64_t *chg;                     /* ids listed in the change log since the last load, sorted */
    size_t nchg, cchg;
    uint32_t n_unchanged;             /* zones not sent: serial and change log say nothing happened, or the digest is the same */
    uint32_t n_deleted;               /* ZONE_DELETE messages */
    uint32_t n_read;                  /* zones read and converted */
    char errtext[240];                /* the last database error (printable), for the ZONE_FAILED of a one-zone request */
    bool verdict;                     /* errtext is what the database has: the zone is refused; false: it could not be read (ZONE_FAILED tag 6) */
    bool sv_ask;                      /* 0.8: a row of karidns_reload_requests names the zone: whether its version is installed is asked for (sv_named()) */
    bool one_zone;                    /* not a fetch: the load reads one zone (a one-zone request) */
    bool one_found;                   /* ... and the database has a zone of that name (its mapping may give it to another view) */
    const char *one_file;             /* ... the file of its source (NULL: none) */
    bool told;                        /* ... and errtext is the answer to it (the database was read), without being a verdict on the zone */
    bool nr_tag;                      /* fetch worker: the Backend takes ZONE_FAILED tag 6 */
    bool nr_sent;                     /* fetch worker: the last failure that was sent was no verdict */
    /* B7a: karidns_profiles of the source being read (loaded before the conversion threads start, read only while they
     * run) and the profiles already sent in the open batch (a PROFILE goes out once per batch and text) */
    struct lprof { char *name; char *text; const char *bad; } *profs;
    size_t nprofs, cprofs;
    bool prof_oom;
    struct psent { char name[256]; char *text; size_t len; } *psent;      /* text: a copy of what was sent (slots from npsent on keep their old copy for reuse) */
    size_t npsent, cpsent;
    /* B12, --check (read only, nothing is sent): the zone checks of `karicheck db`; all zero in the other modes */
    bool check;
    db_check_opts_t chk_opts;
    unsigned chk_zones;               /* zones read */
    char **chk_cat;                   /* domains.catalog of zones[i] (NULL if NULL) */
    size_t chk_ncat, chk_ccat;
    struct chk_map { int64_t did; char *view; } *chk_map;     /* the rows of karidns_domain_views, in domain_id order */
    size_t chk_nmap, chk_cmap;
    ecs_tag_def_t *chk_ecs, *chk_loc; /* names of the tag definitions of the server configuration (--ecs-tag / --location-tag): only .tag is set */
    int chk_necs, chk_nloc;
    uint8_t chk_pol[ZC_N];            /* --zone-checks: the check-* severities of the configuration (CHK_DEFAULT where nothing is written) */
    uint8_t chk_names;
    bool chk_have_pol;
    /* 0.8 A10: the catalog producers of the zones being converted (producers_load(), before the conversion threads start; read only while they run) */
    lprod_t *prods;
    size_t nprods, cprods;
    bool catprod_flag;                /* the fetch worker's copy of the configuration: the Backend takes the ZONE_BEGIN flag KDB_ZF_CATALOG_PRODUCED and says which version it has (CONFIG tag 13) */
    bool snap_open;                   /* 0.8 A10: a snapshot of x->conn is open (run_view_once(), run_check()); the catalog reads open one of their own when none is (PostgreSQL scans need one) */
} ctx_t;

static int stream_write(ctx_t *x, const uint8_t *msg, size_t len);

/* ------------------------------------------------------------------------------------------------------------- */
/* stream mode state: the Backend's CONFIG, the requests, the inventory                                           */
/* ------------------------------------------------------------------------------------------------------------- */

typedef struct {
    uint16_t index;
    bool shared;                             /* the source is the global one: karidns_domain_views maps zones to this view (B6b) */
    char *name, *source, *conninfo;          /* source: the file (sqlite3) or schema (postgresql); NULL = driver default */
    uint8_t auto_reload;
    uint32_t poll_interval, coalesce_ms;
    uint64_t max_records, max_bytes;
    bool has_cursor;                         /* 0.7 WP7a: the Backend's change-log cursor and the identity of its database (CONFIG tags 11..13) */
    uint64_t cursor;
    uint8_t ident[KDB_IDENT_MAX];
    uint8_t ident_len;
} lview_t;

typedef struct {
    uint64_t generation;
    char driver[40], server_id[72];
    uint32_t default_ttl, loader_threads;
    bool dir_only;
    bool signer_wait;                        /* database { signer-wait }: a changed zone of the signer waits for the signer */
    bool sigw_mark;                          /* 0.7: the Backend takes the ZONE_BEGIN flag KDB_ZF_SIGNER_WAIT (CONFIG tag 11) */
    bool served;                             /* 0.8: the Backend answers SERVED_ASK (CONFIG tag 14) */
    bool catprod;                            /* 0.8 A10: the Backend takes ZONE_BEGIN flag KDB_ZF_CATALOG_PRODUCED and says the serial it has in FETCH_REQ tag 10 (CONFIG tag 13) */
    bool not_read;                           /* 0.7: the Backend takes ZONE_FAILED tag 6 (CONFIG tag 12) */
    int bulk_threshold;
    bool store_proto;                        /* 0.7 WP7a: the store protocol (MANIFEST / CHANGES) instead of INVENTORY */
    lview_t *views;
    size_t nviews;
} lcfg_t;

typedef struct { uint64_t id; bool force, refused; char view[256]; char zone[DNS_NAME_TEXT_SIZE]; } lreq_t;      /* refused: the Backend refused the zone (RELOAD_REQ force 2); view: its name in the CONFIG that stood before the request ("" = none): a newer one can number the views anew before the request is done */

/* D1a: a FETCH_REQ waiting for the fetch thread (priority 0 = a parked query waits, 1 = warm-up, 2 = background) */
typedef struct { uint64_t id; uint16_t view; uint8_t prio, mode; bool range; int64_t source_id; int64_t at; char zone[DNS_NAME_TEXT_SIZE];
                 bool has_serial; uint32_t have_serial; } freq_t;   /* at: CLOCK_MONOTONIC ms of the enqueue; have_serial: the serial of the Backend's version (FETCH_REQ tag 10, 0.8 A10) */
/* more than this is answered "busy" (design 6.1).  0.7 first-fill latency: the Backend keeps up to 1024 bodies of the fill in flight (fill_max_for(), dns_db_ingest.c) beside the
 * requests of queries (fetch-concurrency, at most 256): 1280, so that neither is turned away */
#ifndef FQ_MAX
#define FQ_MAX 1280
#endif
/* 0.7: a fetch worker that finds several requests of the same kind queued reads them together (fetch_batch()): one snapshot, one statement per table for
 * the zones instead of about a dozen statements for every one.  The most requests of one batch: FETCH_BATCH_MAX for the requests of queries, the warm-up and the
 * lookups (a query waits for its batch: small batches keep its time short), FETCH_BG_BATCH_MAX (DB_IN_MAX, one IN statement) for the bodies of the fill (the background class):
 * PostgreSQL 10M zones, 2556 s with about 2 zones a statement against SQLite3's 490 s (2026-11-27: the statements were the cost).  At most FB_MAX. */
#define FB_MAX DB_IN_MAX
#ifndef FETCH_BATCH_MAX
#define FETCH_BATCH_MAX 16
#endif
#define FETCH_BG_BATCH_MAX DB_IN_MAX
/* 0.7 first-fill latency: while more than FETCH_BATCH_MAX requests of queries queue, their batches take up to FETCH_QUEUED_BATCH_MAX (a batch costs about one read whatever its size: the 8-CPU Xeon test server, PostgreSQL
 * 10M zones under 2500 cold queries a second, the queries read about 7 zones a read and queued past park-timeout); with few queued they stay small (a query waits for its batch) */
#define FETCH_QUEUED_BATCH_MAX 64
struct fbatch {
    size_t n;
    bool lookup;                              /* the requests are lookups of names (modes KDB_FETCH_LOOKUP, _LOOKUP_FULL); else bodies of zones (KDB_FETCH_FULL) */
    freq_t rq[FB_MAX];
    bool done[FB_MAX];                        /* the request has its answer: a zone (or its ZONE_FAILED), a LOOKUP_RESULT */
    bool lk_found[FB_MAX];                    /* lookups: the zone that was found (its id and canonical name), for the body that follows a KDB_FETCH_LOOKUP_FULL */
    int64_t lk_id[FB_MAX];
    char lk_name[FB_MAX][DNS_NAME_TEXT_SIZE];
};
/* A request of a query or of the warm-up that has waited this long in fq goes before the priorities between them (the oldest first), so that neither starves the other;
 * a request of the fill (the background class) never goes before them for its age (0.7 first-fill latency, fq_pick()); it has a small share of its own (FQ_BG_SHARE_MS).
 * KARIDNS_FETCH_AGING_MS in the environment replaces it (a test switch: the supervisor starts the loader with a cleared environment).
 * Why it is kept (measured 2026-11-29 on a FreeBSD VM: 60000 zones, a hot list of 8000, loader-threads 1, a test read delay of 5 ms, a sustained cold flood of 1000 qps): the warm-up went on at about
 * 15 zones/s with the aging and about 1.5 zones/s without it, i.e. without it the warm-up starves for as long as the flood lasts.  It costs about 3 ms of the flood's p99 (14.7 ms
 * instead of 11.5 ms). */
#define FQ_AGING_MS 200
static int64_t g_fq_aging_ms = FQ_AGING_MS;
/* 0.8: queries that never stop must not hold the background class back for ever: the versions of changed zones come with it, and until then the old ones are served.  Queries first is the rule still: while they wait,
 * a read of the background goes before them only when at least one of theirs was read since the last one, and when that one has been over for FQ_BG_SHARE_MS and for FQ_BG_SHARE_REST times as long as it took.
 * One such read at a time, of FETCH_BATCH_MAX zones at the most.
 * Such a turn makes the queries that came during it wait for one read more, three in all, and it takes from the queries what they may need: with fetch-concurrency 16 (the default with one worker) a worker reads for 16 of
 * them at a time, and one that reads for 13 each time has not a quarter of its time to give (reads of 100 ms, 130 queries a second: a third of them and more were lost, the queue only grew).  So the rest is FQ_BG_SLOW_REST times
 * the read, a minute at the most, while more queries wait than one read of each worker takes (fq_crowded(): the Backend says with each request how many it has), and when the last read of the background or one of the queries
 * since then took more than FQ_BG_SLOW_MS (that one counts then: the next may be as long), where three are longer than a query waits by default (park-timeout, 800 ms): the background does not stand still, and about one query in a hundred pays for it.  (A worker with no query to read for reads the background as ever.) */
#define FQ_BG_SHARE_MS 200
#define FQ_BG_SHARE_REST 3
#define FQ_BG_SLOW_MS 250
#define FQ_BG_SLOW_REST 100
#define FQ_BG_SLOW_REST_MAX_MS 60000
static int64_t g_fq_bg_share_ms = FQ_BG_SHARE_MS;             /* (KARIDNS_FETCH_SHARE_MS in the environment replaces it, a test switch as KARIDNS_FETCH_AGING_MS) */
#ifdef KARIDNS_TEST_EVICT
/* the test builds only (tests/run_db_signer_restart_test.sh R7, R10): KARIDNS_TEST_SIGW_PAUSE=<file> (a pass that holds, after it read the signer's state and before it reads a zone),
 * KARIDNS_TEST_FETCH_PAUSE=<file> (a read of the fetch pool, before its snapshot), KARIDNS_TEST_FETCH_HOLD=<file> (a zone the fetch pool has read, before it is sent),
 * KARIDNS_TEST_PLAN_PAUSE=<file> (a load without the store, after it compared the zones and before it reads them): while <file> exists the loader waits there (at most 30 s), and makes <file>.on (new, O_EXCL,
 * never through a link) to say that it waits */
static void test_pause(const char *env) {
    const char *f = getenv(env);
    if (!f || !*f || access(f, F_OK) != 0) return;
    char on[PATH_MAX];
    snprintf(on, sizeof(on), "%s.on", f);
    const int fd = open(on, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd >= 0) close(fd);
    for (int i = 0; i < 300 && access(f, F_OK) == 0; i++) usleep(100000);
}
/* KARIDNS_TEST_FETCH_PAUSE: a number in the file says how many reads of the pool go on before the others wait (an empty file: none) */
static void test_fetch_pause(void) {
    static _Atomic int passed;
    const char *f = getenv("KARIDNS_TEST_FETCH_PAUSE");
    char b[16];
    if (!f || !*f) return;
    const int fd = open(f, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        atomic_store(&passed, 0);
        return;
    }
    const ssize_t n = read(fd, b, sizeof(b) - 1);
    close(fd);
    b[n > 0 ? n : 0] = '\0';
    if (atomic_fetch_add(&passed, 1) < atoi(b)) return;
    test_pause("KARIDNS_TEST_FETCH_PAUSE");
}
/* the test builds only (KARIDNS_TEST_EVICT: `make coverage`, karidns-dbloader-evict): KARIDNS_TEST_FETCH_DELAY_MS, a slow database; every read of the fetch pool (one request or a
 * batch) waits this long first (tests/run_db_firstfill_latency_test.sh; the supervisor clears the environment, so the test starts the loader through a script that sets it) */
static int64_t g_test_fetch_delay_ms;
/* (review #279, B) KARIDNS_TEST_FILL_FAIL=1: every request of the fill (the background class) is answered ZONE_FAILED, a read error of the database, so that a test can see a fill whose reads fail */
static bool g_test_fill_fail;
#endif
/* 0.7: the reads of the fetch pool, for the line of fr_report(): statements of zones (scan_records_in() or the one-zone reads), and the zones they read; [0] the requests of queries,
 * the warm-up and the lookups, [1] the background class (the fill).  The workers add, the fetch thread reports. */
static _Atomic uint64_t g_fr_calls[2], g_fr_zones[2];
static void fr_note(bool bg, uint64_t zones) {
    atomic_fetch_add_explicit(&g_fr_calls[bg], 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_fr_zones[bg], zones, memory_order_relaxed);
}

#define LREQ_MAX 64
#define IDX_SLOTS 65536                      /* view indexes are u16 */

/* B11: the zones that failed in a load (the loader could not read or convert them, or the Backend rejected them), for the
 * failed_zones column of karidns_server_status.  Collected while fz.on; entries keep the view so that the load of several sources
 * can be split per source. */
#define FZ_MAX_ENT 256                       /* failures kept; more set `overflow` */
#define FZ_LINE 512
#define FZ_REPORT_LINES 64                   /* lines of failed_zones */
#define FZ_REPORT_BYTES 4096                 /* bytes of failed_zones (without the NUL) */
typedef struct { uint16_t view; char text[FZ_LINE]; } fz_ent_t;
typedef struct {
    bool on, overflow;
    unsigned n;
    fz_ent_t ent[FZ_MAX_ENT];
} fz_t;

/* B11: one watcher per source (schema) whose database has karidns_reload_requests; see the block before auto_send_status() */
#define SV_ROW_MS 1000                       /* 0.8: a status row that names zones that are not installed is written again once in this time at most */
#define SV_TAIL 160                          /* 0.8: the room in it for the lines that only count */
#define RW_MAX 64                            /* sources watched */
#define RW_ZONES 64                          /* different zones of one coalesced request batch; more is a diff of the whole source */
#define RW_ERRLEN 160
#define RW_RETRY_MS 10000                    /* a status row that could not be written is tried again after this */
#define RW_ABSENT_MS 60000                   /* a source without the tables is looked at again after this */
#define RW_FD_BASE ((size_t)1 << 20)         /* pfs_slot values from here on are watchers (index = value - RW_FD_BASE) */
typedef struct {
    char *source, *conninfo;                 /* the key: the view's source (schema) and conninfo-file */
    uint16_t *views;                         /* indexes of the views that read this source (from the CONFIG) */
    size_t nv, cv;
    bool in_cfg;
    const db_driver_t *drv;
    db_conn_t *conn;
    bool absent;                             /* the source has no karidns_reload_requests (looked at again later) */
    bool seeded;                             /* `last` is valid */
    bool startup_seeded;                     /* `last` was taken before a load that follows: that load's outcome is reported */
    bool has_status;                         /* karidns_server_status exists */
    bool applied_ok;                         /* the outcome of the last reload that counted (every zone loaded) */
    uint64_t last;                           /* the highest generation applied */
    char last_at[DB_REQ_AT], rep_at[DB_REQ_AT];   /* 0.8: the marks of the requests `last` and rep_gen: the database is the one they were read from while it has them (rw_other()) */
    bool other;                              /* 0.8: it has not: its requests are read from the first, every zone is compared */
    int64_t next_poll, flush_at, open_retry_at, report_retry_at;
    bool rep_pending;                        /* a status row is waiting to be written */
    uint64_t rep_gen;
    bool rep_ok;
    char *rep_text;                          /* FZ_REPORT_BYTES + 1 */
    char *fail_text, *row_text;              /* 0.8: the zones that failed, and with the zones that are not installed (sv_text()): as the last report had them, written or not */
    bool fail_ok, rep_due;                   /* fail_ok: no zone failed in the last reload; rep_due: a generation was applied and the row does not say so yet (rw_look()) */
    uint64_t sv_seen;                        /* lio.sv_changes at the last look at the row */
    int64_t row_at;                          /* when the row was made last (CLOCK_MONOTONIC ms), 0: a look at it is not put off */
    int64_t all_at;                          /* 0.8: a request of every zone waits for others until then (the coalesce window) */
    char (*zbuf)[DNS_NAME_TEXT_SIZE];        /* RW_ZONES names of the request batch being built (allocated at the first request) */
    int64_t rep_time;                        /* wall clock seconds of the last status row written, 0 = never */
    bool listen_noted;
    char perr[RW_ERRLEN], rerr[RW_ERRLEN];   /* the last error reading requests / loading, and writing the status row ("" = none) */
} rw_t;

static const char *g_state_file;             /* --state-file (D1a step 7): where the hot list is kept; NULL = nowhere */

struct lio {
    int fd;
    kdb_framer_t fr;
    uint8_t *body;                           /* KDB_MAX_BODY */
    uint8_t rbuf[65536];
    bool eof, failed;
    lcfg_t cfg;                              /* in use by a load */
    bool have_cfg;
    lcfg_t newcfg;                           /* the latest CONFIG, adopted between two loads (a load walks cfg.views) */
    bool have_newcfg;
    bool newcfg_over;                        /* a CONFIG with other sources was replaced by the next one before it was taken */
    bool inv_end;
    uint64_t inv_entries, inv_seq;
    lreq_t req[LREQ_MAX];
    size_t nreq;
    bool is_fetch;                           /* D1a: the fetch stream: the Backend sends CONFIG (fetch_take_cfg()) and FETCH_REQ, queued in fq */
    uint8_t *fcfg_body;                      /* ... the body of the CONFIG that came last on it */
    size_t fcfg_len;
    freq_t fq[FQ_MAX];
    size_t nfq;
    /* D1a: the fetch stream is served by a pool of workers (loader-threads of them) and read by the thread that owns the stream.  fq, nfq, fq_idle and
     * fq_allowed are guarded by fq_lock (fq_cond: a request came, the pool size changed, wstop); wlock makes the messages of one zone (or one ZONE_FAILED)
     * go out together, so that the zones of two workers do not mix on the stream.  wstop ends the workers (the stream is gone, or a worker failed). */
    pthread_mutex_t fq_lock, wlock;
    pthread_cond_t fq_cond;
    size_t fq_idle, fq_allowed;
    size_t fq_bg_active;                     /* 0.7: workers reading requests of the fill now (at most fq_bg_limit(): the others are the queries') */
    int64_t fq_bg_end, fq_bg_took;           /* 0.8: when the last read of the fill was over (0 = none yet), and how long it took (FQ_BG_SHARE_MS) */
    bool fq_fg_since;                        /* ... and whether a request of the queries was read since */
    int64_t fq_fg_took;                      /* ... and how long the longest of them took */
    uint32_t fq_fgp;                         /* 0.7 plan A: the foreground pressure the Backend sent last (FETCH_REQ tag 9, <= KDB_FGP_MAX) ... */
    int64_t fq_fgp_at;                       /* ... and when (CLOCK_MONOTONIC ms, 0 = never): fq_bg_cap() */
    _Atomic bool wstop;
    uint64_t fq_busy;                        /* requests turned away because fq was full (the thread answers them) */
    freq_t fbusy[8];                         /* ... the first few, to be answered "busy" */
    size_t nfbusy;
    bool reload_all;                        /* a RELOAD_REQ scope all arrived (or the queue overflowed) */
    bool all_asked;                         /* 0.7: ... a RELOAD_REQ scope all did (not only the overflow: that one keeps the signer's holds, ctx_t.sigw_keep) */
    bool all_force;                         /* ... with force (store protocol: a full pass) */
    bool again;                             /* D1a: the Backend answered SEND_BODY to a summary: another diff soon, to send the zones whole */
    uint64_t all_req_id;                     /* the request id of the last scope all request, 0 = none */
    uint64_t batch_seq;
    uint64_t batches_ended, batch_results;   /* BATCH_ENDs sent / BATCH_RESULTs received: a load waits for the difference */
    uint32_t batch_store_err;            /* 0.7: BATCH_RESULT tag 7 of the batch being waited for (the errno; 0 = recorded) */
    uint8_t vmask[KDB_VIEW_MASK_MAX];    /* 0.8 K6: the views of the load being made that could not be read (bit n of octet n/8 = view n), BATCH_END tag 6; vmask_len: the octets up to the last bit set */
    size_t vmask_len;
    unsigned store_tries;                /* ... such batches in a row */
    _Atomic int64_t store_said_ms;       /* ... and when that was logged last: once when it begins, then every 10 minutes */
    bool store_quiet;                    /* ... the last one was not */
    int64_t store_retry_at;              /* ... the next load that only repeats one is not made before (store_retry_ms()) */
    uint64_t n_results, n_rejected, n_shadowed;   /* ZONE_RESULTs of the current batch */
    char first_reject[130];
    /* the inventory and the per-view state, by view name */
    inv_t inv;
    uint32_t gen;
    char **vnames;
    vstate_t *vst;
    size_t nvn, cvn;
    int32_t *idx_slot;                       /* view index -> slot of vnames, -1 = no such view in the current CONFIG */
    struct pollfd *pfs;                      /* B10: poll set of the main loop: the stream, then the connections that notify (PostgreSQL LISTEN) */
    size_t *pfs_slot, cpfs;
    /* B11: multi-server reload requests */
    fz_t fz;
    rw_t rw[RW_MAX];
    size_t nrw;
    char sid[72], sid_why[100];              /* the server id the loader reports under; why it has none */
    bool sid_ok, sid_warned;
    bool status_dirty;                       /* an AUTO_STATUS is due (auto reload or reload request state changed) */
    /* 0.8: the question that is under way (SERVED_ASK), one at a time: its number (0: none), the view, what was asked */
    uint64_t sv_seq, sv_last, sv_changes;    /* sv_last: the last number; sv_changes: counts the changes of the lists of all views */
    size_t sv_slot, sv_nq;
    int64_t sv_wake;                         /* the next question, or look at a row, that is due without an answer (INT64_MAX: none) */
    uint32_t sv_epoch;
    bool sv_all;                             /* it is a look at every zone */
    bool sv_sk;                              /* it is one of sk_run() */
    struct { int64_t id; uint64_t gen, at; bool force; int64_t since; char shown[100]; } sv_q[KDB_SERVED_MAX];      /* (since, shown: only sk_run()) */
    /* D1a step 7 (design 8.4): the hot list.  hot_asm collects the parts of a HOT_LIST; the complete list waits in hot_fresh for the main loop (a HOT_ACK
     * is a message between batches, so nothing is sent from the reader); hot_cur is the list the state file holds (read at the start). */
    kdb_hotl_t hot_asm, hot_fresh, hot_cur;
    bool hot_open, hot_ready, hot_on_disk, warm_sent;
    char hot_why[200];                       /* why the state file could not be read (KDB_HF_UNREADABLE): the file is then not replaced */
    uint64_t hot_id, hot_fresh_id, warm_seq;
    uint32_t hot_next, hot_limit, hot_fresh_limit, hot_dropped, hot_fzones;
    int hot_fstate;                          /* KDB_HF_* of the state file at the start */
};

static uint32_t name_hash(uint16_t vslot, const char *s) {
    uint32_t h = 2166136261u ^ vslot;
    for (; *s; s++) {
        h ^= (uint8_t)tolower((unsigned char)*s);
        h *= 16777619u;
    }
    return h;
}

static inv_ent_t *inv_find(inv_t *t, uint16_t vslot, const char *name) {
    if (!t->nb) return NULL;
    uint32_t h = name_hash(vslot, name);
    for (inv_ent_t *e = t->tab[h & (t->nb - 1)]; e; e = e->next)
        if (e->hash == h && e->vslot == vslot && strcasecmp(e->name, name) == 0) return e;
    return NULL;
}

/* the entry for (view, name), created empty (not known) if there is none; NULL on out of memory */
static inv_ent_t *inv_get(inv_t *t, uint16_t vslot, const char *name) {
    inv_ent_t *e = inv_find(t, vslot, name);
    if (e) return e;
    if (t->count >= t->nb) {
        size_t nnb = t->nb ? t->nb * 2 : 1024;
        inv_ent_t **nt = calloc(nnb, sizeof(*nt));
        if (!nt) return NULL;
        for (size_t i = 0; i < t->nb; i++) {
            inv_ent_t *p = t->tab[i];
            while (p) {
                inv_ent_t *nx = p->next;
                p->next = nt[p->hash & (nnb - 1)];
                nt[p->hash & (nnb - 1)] = p;
                p = nx;
            }
        }
        free(t->tab);
        t->tab = nt;
        t->nb = nnb;
    }
    size_t l = strlen(name);
    e = calloc(1, sizeof(*e) + l + 1);
    if (!e) return NULL;
    memcpy(e->name, name, l + 1);
    e->vslot = vslot;
    e->hash = name_hash(vslot, name);
    e->next = t->tab[e->hash & (t->nb - 1)];
    t->tab[e->hash & (t->nb - 1)] = e;
    t->count++;
    return e;
}

static void inv_del(inv_t *t, inv_ent_t *e) {
    inv_ent_t **pp = &t->tab[e->hash & (t->nb - 1)];
    while (*pp && *pp != e) pp = &(*pp)->next;
    if (*pp) {
        *pp = e->next;
        t->count--;
        free(e);
    }
}

static void inv_free(inv_t *t) {
    for (size_t i = 0; i < t->nb; i++) {
        inv_ent_t *e = t->tab[i];
        while (e) {
            inv_ent_t *nx = e->next;
            free(e);
            e = nx;
        }
    }
    free(t->tab);
    memset(t, 0, sizeof(*t));
}

/* slot of a view name that is in lio.vnames already, -1 if the loader has never been told of it */
static int vslot_find(const struct lio *io, const char *name) {
    for (size_t i = 0; i < io->nvn; i++)
        if (strcasecmp(io->vnames[i], name) == 0) return (int)i;
    return -1;
}

/* slot of a view name in lio.vnames (appended when new); (uint16_t)-1 on out of memory.  The slot is stable for the
 * life of the process, so the inventory and the change log positions survive a CONFIG that renumbers the views. */
static int vslot_get(struct lio *io, const char *name) {
    for (size_t i = 0; i < io->nvn; i++)
        if (strcasecmp(io->vnames[i], name) == 0) return (int)i;
    if (io->nvn == io->cvn) {
        size_t nc = io->cvn ? io->cvn * 2 : 8;
        char **nn = realloc(io->vnames, nc * sizeof(*nn));
        if (!nn) return -1;
        io->vnames = nn;
        vstate_t *nv = realloc(io->vst, nc * sizeof(*nv));
        if (!nv) return -1;
        io->vst = nv;
        io->cvn = nc;
    }
    char *d = strdup(name);
    if (!d) return -1;
    io->vnames[io->nvn] = d;
    memset(&io->vst[io->nvn], 0, sizeof(vstate_t));
    return (int)io->nvn++;
}

/* D1a: the zones the fetch thread served.  The fetch thread has no inventory (the main thread owns it), so it queues what it sent and the main thread
 * applies the queue to the inventory before it reads it (fev_drain()): a zone that came into the Backend's memory by a fetch is resident there, and a
 * later change of it is sent whole instead of as a summary.  A queue that is full (or no memory) drops the event: the zones that changed
 * since that read began are then sent whole (g_fev_lost), as any of them may be the one that was read before its change. */
#define FEV_MAX 65536
typedef struct fev {
    struct fev *next;
    int64_t source_id;
    uint32_t serial;
    uint64_t change_seq;                                 /* g_change_seq before the read began */
    uint8_t digest[KDB_DIGEST_LEN];
    char view[DNS_NAME_TEXT_SIZE];
    char name[DNS_NAME_TEXT_SIZE];
} fev_t;
static pthread_mutex_t g_fev_lock = PTHREAD_MUTEX_INITIALIZER;
static fev_t *g_fev_head, *g_fev_tail;
static _Atomic size_t g_fev_n;
static _Atomic uint64_t g_fev_dropped;
static _Atomic uint64_t g_fev_lost = UINT64_MAX;         /* the smallest change_seq of the events that were dropped and that fev_drain() has not looked at (UINT64_MAX: none) */
static _Atomic uint64_t g_change_seq;                    /* zones the main thread sent because the change log names them */

static void fev_lose(uint64_t change_seq) {
    atomic_fetch_add_explicit(&g_fev_dropped, 1, memory_order_relaxed);
    uint64_t o = atomic_load(&g_fev_lost);
    while (change_seq < o && !atomic_compare_exchange_weak(&g_fev_lost, &o, change_seq)) {}
}

static void fev_push(const char *view, const char *canon, int64_t source_id, uint32_t serial, const uint8_t digest[KDB_DIGEST_LEN], uint64_t change_seq) {
    if (!view || atomic_load_explicit(&g_fev_n, memory_order_relaxed) >= FEV_MAX) {
        fev_lose(change_seq);
        return;
    }
    fev_t *f = malloc(sizeof(*f));
    if (!f) {
        fev_lose(change_seq);
        return;
    }
    f->next = NULL;
    f->source_id = source_id;
    f->serial = serial;
    f->change_seq = change_seq;
    memcpy(f->digest, digest, KDB_DIGEST_LEN);
    snprintf(f->view, sizeof(f->view), "%s", view);
    snprintf(f->name, sizeof(f->name), "%s", canon);
    pthread_mutex_lock(&g_fev_lock);
    if (g_fev_tail) g_fev_tail->next = f;
    else g_fev_head = f;
    g_fev_tail = f;
    atomic_fetch_add_explicit(&g_fev_n, 1, memory_order_release);
    pthread_mutex_unlock(&g_fev_lock);
}

/* main thread: what the fetch thread served goes into the inventory.  It is not known to be what the Backend has: the Backend drops the body of a fetch when the zone got another version since the
 * request, and the bodies of the two streams are installed in the order in which it reads them.  So when a zone was served in another version than the inventory has, or was read before a change that
 * has been sent since (the serial may be the same), the entry is marked (dirty): the next diff sends the zone whole, whatever its digest is.  Taking the version for the one that is served made the
 * digest gate hold back the last change for ever (tests/run_db_fetch_order_test.sh).  A zone whose version is on its way is judged when the answer comes (KDB_T_ZONE_RESULT).
 * A diff of every zone follows (again), for nothing else may ever look at the zone.  Not for a zone of the view `comparing` (-1: none): the diff that calls this is about to compare all of
 * them.  A load of one zone compares no other, and one of several views is over with the views before. */
static void fev_drain(struct lio *io, int comparing) {
    const uint64_t lost = atomic_load(&g_fev_lost) == UINT64_MAX ? UINT64_MAX : atomic_exchange(&g_fev_lost, UINT64_MAX);
    for (size_t b = 0; lost != UINT64_MAX && b < io->inv.nb; b++)
        for (inv_ent_t *e = io->inv.tab[b]; e; e = e->next)
            if (e->changed_at > lost) {
                e->dirty = true;
                e->fetched = true;
                if (!e->has_pend && (int)e->vslot != comparing) io->again = true;
            }
    if (atomic_load_explicit(&g_fev_n, memory_order_acquire) == 0) return;
    pthread_mutex_lock(&g_fev_lock);
    fev_t *f = g_fev_head;
    g_fev_head = g_fev_tail = NULL;
    atomic_store_explicit(&g_fev_n, 0, memory_order_release);
    pthread_mutex_unlock(&g_fev_lock);
    while (f) {
        fev_t *nx = f->next;
        int slot = vslot_find(io, f->view);              /* (a view the CONFIG never named gets no slot from a fetch result) */
        inv_ent_t *ie = slot >= 0 ? inv_get(&io->inv, (uint16_t)slot, f->name) : NULL;
        if (ie && !ie->known && ie->refused) {
            ie->fetched = true;              /* (a zone that was refused and is read again for a question: whether this body was taken nobody has said, so it is offered as before) */
        } else if (ie) {
            const bool other = ie->known && !ie->has_pend &&
                               (ie->source_id != f->source_id || ie->serial != f->serial || (ie->resident && memcmp(ie->digest, f->digest, KDB_DIGEST_LEN) != 0));      /* (an entry without data has no digest) */
            if (other || ie->changed_at > f->change_seq) {
                ie->dirty = true;
                if (!ie->has_pend && slot != comparing) io->again = true;
            }
            ie->known = true;
            ie->resident = true;
            ie->fetched = true;
            ie->source_id = f->source_id;
            ie->serial = f->serial;
            memcpy(ie->digest, f->digest, KDB_DIGEST_LEN);
        }
        free(f);
        f = nx;
    }
}

/* The list of the zones that wait for the signer without the entries that sigw_del() let go: one pass.  A deletion moved the tail of the array (a mass release of 100,000 zones, in the
 * order of the ids, moved about 160 GB on the thread of the loader: review of 2026-12-11 R1-2); now it marks the entry, and this runs once for many deletions. */
static void sigw_clean(vstate_t *vs) {
    if (!vs->sigw_dead) return;
    size_t w = 0;
    for (size_t i = 0; i < vs->nsigw; i++)
        if (vs->sigw[i].name) vs->sigw[w++] = vs->sigw[i];
    vs->nsigw = w;
    vs->sigw_dead = 0;
}

static size_t sigw_count(const vstate_t *vs) { return vs->nsigw - vs->sigw_dead; }       /* the zones that wait */

static void sigw_free(vstate_t *vs) {
    for (size_t i = 0; i < vs->nsigw; i++) free(vs->sigw[i].name);
    free(vs->sigw);
    vs->sigw = NULL;
    vs->nsigw = 0;
    vs->sigw_dead = 0;
    free(vs->was);
    vs->was = NULL;
    vs->nwas = vs->cwas = vs->was_dead = 0;
    vs->sk_on = false;
    free(vs->cov);
    vs->cov = NULL;
    vs->ncov = 0;
}

/* 0.8: is a zone that a reload request asked for installed at the Backend?  BATCH_RESULT says that the entry of the zone was taken; its body is fetched after that and can be slow, held for the signer or refused.
 * The row of karidns_server_status says `ok` only when the Backend has the version that was asked for, or a newer one.  The Backend knows (its records and images say it) and is asked: SERVED_ASK, for the zones of the
 * list vstate_t.sv, until each is installed or gone; pauses that double up to poll-interval are only how often it is asked, never an answer.  A request of every zone, a start (nothing of the time before is known) and a
 * list that is full are a look at every record of the Backend, which puts on the list what is not installed, and stops while the list is full: a few hundred octets a zone that waits, whatever the number of zones.  A
 * pass over the database (another database, a gap in its change log) begins it again: the generations on the list can be of the database before. */
static bool sigw_has(const vstate_t *vs, int64_t id);
static void sk_answer(vstate_t *vs, struct lio *io, const kdb_msg_t *m);
static void sv_drop(struct sv *e) {
    free(e->name);
    free(e->why);
}
static void sv_clear(struct lio *io, vstate_t *vs) {
    for (size_t i = 0; i < vs->nsv; i++) sv_drop(&vs->sv[i]);
    if (vs->nsv || vs->sv_scan) io->sv_changes++;
    vs->nsv = vs->sv_at = 0;
    vs->sv_scan = vs->sv_full = vs->sv_force = false;
}
static void sv_free(struct lio *io, vstate_t *vs) {
    sv_clear(io, vs);
    free(vs->sv);
    vs->sv = NULL;
    vs->csv = 0;
    for (unsigned i = 0; i < SV_OK; i++) free(vs->sv_ok[i].name);
    memset(vs->sv_ok, 0, sizeof(vs->sv_ok));
}
/* look at every zone, from the first */
static void sv_look_all(struct lio *io, vstate_t *vs, bool force) {
    const bool f = force || vs->sv_force;
    sv_clear(io, vs);
    vs->sv_scan = true;
    vs->sv_force = f;
    vs->sv_pos = 0;
    vs->sv_id = 0;
    vs->sv_epoch++;
    vs->sv_next = 0;
    vs->sv_tries = 0;
    io->sv_changes++;
}
static size_t sv_place(const vstate_t *vs, int64_t id) {
    size_t lo = 0, hi = vs->nsv;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        if (vs->sv[mid].id < id) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}
static struct sv *sv_find(const vstate_t *vs, int64_t id) {
    const size_t k = sv_place(vs, id);
    return k < vs->nsv && vs->sv[k].id == id ? &vs->sv[k] : NULL;
}
/* the entry of the zone (made when it has none), as a zone whose state is not known; NULL: out of memory */
static struct sv *sv_put(struct lio *io, vstate_t *vs, int64_t id, const char *name) {
    const size_t k = sv_place(vs, id);
    char *const nm = strdup(name);
    if (!nm) return NULL;
    if (k == vs->nsv || vs->sv[k].id != id) {
        if (vs->nsv == vs->csv) {
            const size_t nc = vs->csv ? vs->csv * 2 : 64;
            struct sv *const n = realloc(vs->sv, nc * sizeof(*n));
            if (!n) {
                free(nm);
                return NULL;
            }
            vs->sv = n;
            vs->csv = nc;
        }
        memmove(&vs->sv[k + 1], &vs->sv[k], (vs->nsv++ - k) * sizeof(*vs->sv));
        memset(&vs->sv[k], 0, sizeof(*vs->sv));
        if (vs->sv_at > k) vs->sv_at++;
    }
    struct sv *const e = &vs->sv[k];
    sv_drop(e);
    e->id = id;
    e->name = nm;
    e->why = NULL;
    e->state = SV_NEW;
    for (unsigned i = 0; i < SV_OK; i++)
        if (vs->sv_ok[i].id == id) {
            free(vs->sv_ok[i].name);
            vs->sv_ok[i].name = NULL;
            vs->sv_ok[i].id = 0;
        }
    io->sv_changes++;
    return e;
}
/* a reload request named the zone, and its entry went to the Backend.  0, or -1 (out of memory) */
static int sv_named(struct lio *io, vstate_t *vs, int64_t id, const char *name, bool stamped, uint64_t gen, uint64_t at, bool force) {
    if (vs->nsv >= SV_MAX && !sv_find(vs, id)) {             /* (no room: every zone is looked at, this one with them) */
        sv_look_all(io, vs, force);
        return 0;
    }
    struct sv *const e = sv_put(io, vs, id, name);
    if (!e) return -1;
    e->gen = gen;
    e->at = at;
    e->stamped = stamped;
    e->force = force;
    e->seen = false;
    e->named = true;
    vs->sv_next = 0;
    vs->sv_tries = 0;
    return 0;
}
static void sv_del(struct lio *io, vstate_t *vs, struct sv *e, bool installed) {
    if (installed && e->named) {
        const unsigned k = vs->sv_nok++ % SV_OK;
        free(vs->sv_ok[k].name);
        vs->sv_ok[k].id = e->id;
        vs->sv_ok[k].name = e->name;
        e->name = NULL;
    }
    sv_drop(e);
    const size_t k = (size_t)(e - vs->sv);
    memmove(e, e + 1, (--vs->nsv - k) * sizeof(*e));
    if (vs->sv_at > k) vs->sv_at--;
    vs->sv_moved = true;
    io->sv_changes++;
}
/* a delete goes to the Backend: the database has no such domain any more (id 0: a delete by name) */
static void sv_gone(struct lio *io, vstate_t *vs, int64_t id, const char *name) {
    if (!vs->nsv) return;
    struct sv *e = id ? sv_find(vs, id) : NULL;
    for (size_t i = 0; !id && !e && name && i < vs->nsv; i++)
        if (strcasecmp(vs->sv[i].name, name) == 0) e = &vs->sv[i];
    if (e) sv_del(io, vs, e, false);
}
/* an entry goes to the Backend: the domain can have another name now */
static int sv_rename(struct lio *io, vstate_t *vs, int64_t id, const char *name) {
    struct sv *const e = vs->nsv && name ? sv_find(vs, id) : NULL;
    if (!e || strcmp(e->name, name) == 0) return 0;
    char *const n = strdup(name);
    if (!n) return -1;
    free(e->name);
    e->name = n;
    io->sv_changes++;
    return 0;
}
static int sv_state(struct lio *io, vstate_t *vs, struct sv *e, uint8_t state, const char *why, size_t wlen) {
    char *w = NULL;
    if (state == KDB_SV_REFUSED && !(w = strndup(why ? why : "refused", why ? wlen : 7))) return -1;
    if (e->state != state || (w && (!e->why || strcmp(w, e->why) != 0))) {
        vs->sv_moved = true;
        io->sv_changes++;
    }
    free(e->why);
    e->why = w;
    e->state = state;
    return 0;
}
static int64_t sv_pause(const vstate_t *vs, int64_t poll_ms) {
    const int64_t p = vs->sv_tries >= 12 ? poll_ms : (int64_t)SV_PAUSE_MS << vs->sv_tries;
    return p < poll_ms ? p : poll_ms;
}
/* SERVED: the answer to the question under way; another one is of a question that was given up, and says nothing.  The Backend is taken at its word for the zones and versions it was asked about, not for more.
 * false: out of memory */
static bool sv_answer(struct lio *io, const kdb_msg_t *m) {
    const kdb_served_t *const a = &m->u.served;
    if (io->sv_seq == 0 || a->seq != io->sv_seq) return true;
    io->sv_seq = 0;
    if (io->sv_slot >= io->nvn) return true;
    vstate_t *const vs = &io->vst[io->sv_slot];
    if (io->sv_sk) {
        sk_answer(vs, io, m);
        return true;
    }
    int64_t poll_ms = 1000;
    for (size_t i = 0; i < io->cfg.nviews; i++)
        if (strcasecmp(io->cfg.views[i].name, io->vnames[io->sv_slot]) == 0) poll_ms = (int64_t)(io->cfg.views[i].poll_interval ? io->cfg.views[i].poll_interval : 1) * 1000;
    kdb_iter_t it;
    kdb_served_entry_t e;
    kdb_served_entries(m, &it);
    if (io->sv_all) {
        if (!vs->sv_scan || io->sv_epoch != vs->sv_epoch) return true;
        const bool stands = a->has_pos && a->pos <= vs->sv_pos;             /* (the view is not in the Backend's configuration now: not asked again at once) */
        while (kdb_served_next(&it, &e)) {
            if (!e.has_zone || e.state == KDB_SV_SERVED || e.state == KDB_SV_NONE || sv_find(vs, e.source_id)) continue;
            struct sv *const s = sv_put(io, vs, e.source_id, e.name);
            if (!s) return false;
            s->gen = e.stamp_gen;
            s->at = e.stamp_time;
            s->stamped = e.stamped;
            s->force = vs->sv_force;
            s->seen = true;
            if (sv_state(io, vs, s, e.state, e.reason.p, e.reason.len) != 0) return false;
        }
        if (a->has_pos) {
            if (stands) {
                vs->sv_next = dns_mono_ms() + sv_pause(vs, poll_ms);
                vs->sv_tries++;
            } else {
                vs->sv_pos = a->pos;
                vs->sv_full = vs->nsv + KDB_SERVED_MAX > SV_MAX;
            }
        } else {
            vs->sv_scan = vs->sv_force = vs->sv_full = false;
        }
        io->sv_changes++;
        return true;
    }
    for (size_t i = 0; i < io->sv_nq && kdb_served_next(&it, &e); i++) {
        struct sv *const s = sv_find(vs, io->sv_q[i].id);
        if (!s || s->gen != io->sv_q[i].gen || s->at != io->sv_q[i].at || s->force != io->sv_q[i].force) continue;      /* (gone, or asked for again meanwhile) */
        if (e.state == KDB_SV_SERVED || (e.state == KDB_SV_NONE && s->seen)) {
            sv_del(io, vs, s, e.state == KDB_SV_SERVED);
            continue;
        }
        static const char none[] = "the server could not take the zone (its log says why)";
        const bool gone = e.state == KDB_SV_NONE;
        if (!gone) s->seen = true;
        if (sv_state(io, vs, s, gone ? KDB_SV_REFUSED : e.state, gone ? none : e.reason.p, gone ? sizeof(none) - 1 : e.reason.len) != 0) return false;
        const size_t k = (size_t)(s - vs->sv);
        if (vs->sv_at <= k) vs->sv_at = k + 1;
    }
    if (vs->sv_at >= vs->nsv) {                              /* the round is over */
        vs->sv_at = 0;
        vs->sv_tries = vs->sv_moved ? 0 : vs->sv_tries + 1;
        vs->sv_moved = false;
        vs->sv_next = dns_mono_ms() + sv_pause(vs, poll_ms);
    }
    if (vs->sv_full && vs->nsv <= SV_MAX / 2) vs->sv_full = false;
    return true;
}

static void io_free_views(struct lio *io) {
    for (size_t i = 0; i < io->nvn; i++) {
        if (io->vst[i].pconn) io->vst[i].pdrv->close(io->vst[i].pconn);
        sigw_free(&io->vst[i]);
        sv_free(io, &io->vst[i]);
        free(io->vnames[i]);
    }
    free(io->vnames);
    free(io->vst);
    free(io->idx_slot);
    free(io->pfs);
    free(io->pfs_slot);
    io->pfs = NULL;
    io->pfs_slot = NULL;
    io->cpfs = 0;
    inv_free(&io->inv);
}

static int emit_file(void *ud, const uint8_t *msg, size_t len) {
    ctx_t *x = ud;
    if (x->io_error) return -1;
    if (x->io) {
        if (stream_write(x, msg, len) != 0) {
            x->io_error = true;
            return -1;
        }
        return 0;
    }
    if (fwrite(msg, 1, len, x->out) != len) {
        x->io_error = true;
        return -1;
    }
    return 0;
}

static int send_enc(ctx_t *x) {
    if (x->enc.err) return -1;
    int rc = emit_file(x, x->enc.buf, x->enc.len);
    kdb_enc_reset(&x->enc);
    return rc;
}

/* D1a: the fetch stream is written by several workers (and its reader): the messages of one zone, or one ZONE_FAILED, are written between these two calls */
static void fw_lock(ctx_t *x) {
    if (x->fetch) pthread_mutex_lock(&x->io->wlock);
}
static void fw_unlock(ctx_t *x) {
    if (x->fetch) pthread_mutex_unlock(&x->io->wlock);
}

/* reasons go into a TLV `str`: printable ASCII, at most 255 bytes */
static void clean_reason(const char *in, char *out, size_t cap) {
    size_t k = 0;
    for (; in && *in && k < cap - 1 && k < 255; in++) out[k++] = (*in >= 0x20 && *in < 0x7F) ? *in : '?';
    out[k] = '\0';
}

/* ------------------------------------------------------------------------------------------------------------- */
/* B11: the zones that failed, for karidns_server_status.failed_zones                                            */
/* ------------------------------------------------------------------------------------------------------------- */

/* in[0..n) (up to a NUL) into out: printable ASCII as it is, every other byte (control characters, DEL, bytes >= 0x80: the column
 * is TEXT and must be valid in the database encoding, and a line must not contain a line end) as \DDD (decimal, like a DNS name).
 * At most cap - 1 bytes and an escape is never cut.  Returns the length. */
static size_t fz_escape(const char *in, size_t n, char *out, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; i < n && in[i] && cap > 0; i++) {
        unsigned char ch = (unsigned char)in[i];
        if (ch >= 0x20 && ch < 0x7F) {
            if (o + 1 >= cap) break;
            out[o++] = (char)ch;
        } else {
            if (o + 4 >= cap) break;
            out[o++] = '\\';
            out[o++] = (char)('0' + ch / 100);
            out[o++] = (char)('0' + ch / 10 % 10);
            out[o++] = (char)('0' + ch % 10);
        }
    }
    if (cap > 0) out[o] = '\0';
    return o;
}

static void fz_reset(fz_t *f, bool on) {
    f->on = on;
    f->overflow = false;
    f->n = 0;
}

/* one failed zone of `view` (while collecting): the line is "name: reason", both escaped, the name cut at 255 bytes */
static void fz_add(fz_t *f, uint16_t view, const char *name, const char *reason, size_t rlen) {
    if (!f->on) return;
    if (f->n >= FZ_MAX_ENT) {
        f->overflow = true;
        return;
    }
    fz_ent_t *e = &f->ent[f->n++];
    e->view = view;
    size_t o = fz_escape(name ? name : "(NULL)", name ? strlen(name) : 6, e->text, 260);
    o += (size_t)snprintf(e->text + o, FZ_LINE - o, ": ");
    fz_escape(reason ? reason : "rejected", reason ? rlen : 8, e->text + o, FZ_LINE - o);
}

/* failed_zones of the views listed, into out (FZ_REPORT_BYTES + 1 bytes): their lines in the order they happened, at most
 * FZ_REPORT_LINES lines and FZ_REPORT_BYTES bytes, "... and N more" for the rest.  *ok = none of the views had a failure (and
 * nothing was dropped for want of room: then the text says so, as the view of the dropped one is not known). */
static void fz_report(const fz_t *f, const uint16_t *views, size_t nv, char *out, bool *ok) {
    size_t o = 0;
    unsigned lines = 0, sel = 0;
    out[0] = '\0';
    for (unsigned i = 0; i < f->n; i++) {
        bool mine = false;
        for (size_t k = 0; k < nv; k++)
            if (views[k] == f->ent[i].view) mine = true;
        if (!mine) continue;
        sel++;
        size_t l = strlen(f->ent[i].text);
        if (lines >= FZ_REPORT_LINES || o + (lines ? 1 : 0) + l > FZ_REPORT_BYTES - 40) continue;     /* 40 bytes: the "... and N more" line */
        if (lines) out[o++] = '\n';
        memcpy(out + o, f->ent[i].text, l);
        o += l;
        lines++;
    }
    out[o] = '\0';
    if (sel > lines) snprintf(out + o, FZ_REPORT_BYTES + 1 - o, "%s... and %u more", lines ? "\n" : "", sel - lines);
    else if (sel == 0 && f->overflow) snprintf(out, FZ_REPORT_BYTES + 1, "(more zones failed than are listed)");
    *ok = sel == 0 && !f->overflow;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* collecting the lists                                                                                           */
/* ------------------------------------------------------------------------------------------------------------- */

static bool names_equal(const char *a, const char *b);
static bool sigw_has(const vstate_t *vs, int64_t id);
static bool st_bad_id(int64_t id, const char *canon);

static int zone_cb(void *ud, const db_zone_row_t *r) {
    ctx_t *x = ud;
    if (x->only_name && !(r->name && names_equal(r->name, x->only_name))) return 0;
    if (x->io && st_bad_id(r->id, r->name)) return 0;      /* (round 3 review, L5: a stream that carries a zone with an id that is not above 0 is refused whole by the Backend (kdb_decode()); the zone is not offered, and the Backend never had it) */
    if (x->nz >= x->zcap) {
        size_t nc = x->zcap ? x->zcap * 2 : 256;
        zinfo_t *nzs = realloc(x->zones, nc * sizeof(*nzs));
        if (!nzs) return x->oom = true;
        x->zones = nzs;
        x->zcap = nc;
    }
    zinfo_t *z = &x->zones[x->nz];
    memset(z, 0, sizeof(*z));
    z->id = r->id;
    z->name = r->name ? strdup(r->name) : NULL;
    z->type = r->type ? strdup(r->type) : NULL;
    z->master = r->master ? strdup(r->master) : NULL;
    z->bad = r->bad ? strdup(r->bad) : NULL;
    if ((r->name && !z->name) || (r->type && !z->type) || (r->master && !z->master) || (r->bad && !z->bad)) goto oom;
    if (x->io) {                                     /* stream mode: the diff needs the canonical name and the serial */
        char canon[DNS_NAME_TEXT_SIZE];
        if (pdns_canonical_zone_name(z->name, canon)) {
            z->canon = strdup(canon);
            if (!z->canon) goto oom;
        }
        z->has_serial = r->soa_content && pdns_soa_serial(r->soa_content, &z->serial);
        z->has_timers = r->soa_content && pdns_soa_timers(r->soa_content, &z->t_refresh, &z->t_retry, &z->t_expire);
    }
    if (x->check) {                                  /* B12: domains.catalog, in step with zones[] */
        if (x->chk_ncat >= x->chk_ccat) {
            size_t nc = x->chk_ccat ? x->chk_ccat * 2 : 256;
            char **ncat = realloc(x->chk_cat, nc * sizeof(*ncat));
            if (!ncat) goto oom;
            x->chk_cat = ncat;
            x->chk_ccat = nc;
        }
        x->chk_cat[x->chk_ncat] = r->catalog ? strdup(r->catalog) : NULL;
        if (r->catalog && !x->chk_cat[x->chk_ncat]) goto oom;
        x->chk_ncat++;
    }
    x->nz++;
    return x->only_name ? 1 : 0;                    /* one zone wanted: stop after it (names are unique) */
oom:                                                 /* the strings of this zone (not counted in nz yet; canon is NULL unless it was made) */
    free(z->name);
    free(z->type);
    free(z->master);
    free(z->canon);
    free(z->bad);
    return x->oom = true;
}

/* 0.6.0 item C: the zones a one-zone reload has read up to a change log position (vstate_t.cov).  A row is covered when it is in what the reload read: SQLite3 the
 * cursor is the highest seq, so pos <= m; PostgreSQL the cursor is the xmin of the snapshot, every transaction below it was finished and is in the snapshot,
 * so pos < m (changes_unsettled tells which). */
static size_t cov_find(const vstate_t *vs, int64_t id) {
    size_t lo = 0, hi = vs->ncov;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (vs->cov[mid].id < id) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

/* is the row at pos (cursor units) settled below the entry's cursor, or a transaction above it that the reload saw (PostgreSQL) */
static bool cov_pos(const struct cov *c, bool unsettled, uint64_t pos) {
    if (unsettled ? pos < c->m : pos <= c->m) return true;
    for (unsigned k = 0; k < c->nx; k++)
        if (c->x[k] == pos) return true;
    return false;
}

static const struct cov *cov_of(const vstate_t *vs, int64_t id) {
    if (!vs->ncov) return NULL;
    size_t i = cov_find(vs, id);
    return i < vs->ncov && vs->cov[i].id == id ? &vs->cov[i] : NULL;
}

static bool cov_covers(const vstate_t *vs, bool unsettled, int64_t id, uint64_t pos) {
    const struct cov *c = cov_of(vs, id);
    return c && cov_pos(c, unsettled, pos);
}

/* the store protocol: an entry of changes_page() stands for the domain's rows of a page, whose positions are lo .. hi.  Covered when every one of them is:
 * all below the cursor (hi is), or one transaction the reload saw (lo == hi); rows of several transactions above the cursor are a change (the ones between
 * lo and hi are not known: the zone may be listed, as before) */
static bool cov_range(const vstate_t *vs, bool unsettled, int64_t id, uint64_t lo, uint64_t hi) {
    const struct cov *c = cov_of(vs, id);
    if (!c) return false;
    if (unsettled ? hi < c->m : hi <= c->m) return true;
    return lo == hi && cov_pos(c, unsettled, hi);
}

/* remember (or move forward) what the zone was read up to: the cursor m and the transactions above it that the reload saw (x[0 .. nx), PostgreSQL); a later
 * reload (m not lower) replaces both, its snapshot sees what the earlier one saw.  -1 on out of memory */
static int cov_set(vstate_t *vs, int64_t id, uint64_t m, const uint64_t *x, unsigned nx) {
    if (nx > COV_XIDS) nx = COV_XIDS;
    size_t i = cov_find(vs, id);
    if (!(i < vs->ncov && vs->cov[i].id == id)) {
        struct cov *n = realloc(vs->cov, (vs->ncov + 1) * sizeof(*n));
        if (!n) return -1;
        vs->cov = n;
        memmove(&n[i + 1], &n[i], (vs->ncov - i) * sizeof(*n));
        n[i].id = id;
        n[i].m = 0;
        n[i].nx = 0;
        vs->ncov++;
    } else if (m < vs->cov[i].m) {
        return 0;
    }
    vs->cov[i].m = m;
    vs->cov[i].nx = (uint8_t)nx;
    if (nx) memcpy(vs->cov[i].x, x, nx * sizeof(*x));
    return 0;
}

static void cov_del(vstate_t *vs, int64_t id) {
    size_t i = cov_find(vs, id);
    if (i >= vs->ncov || vs->cov[i].id != id) return;
    memmove(&vs->cov[i], &vs->cov[i + 1], (vs->ncov - i - 1) * sizeof(*vs->cov));
    vs->ncov--;
}

/* the positions mean nothing any more (the change log was reset or pruned, or could not be read) */
/* Sets the change-log cursor of a view in every place but the end of a drain (st_drain() leaves its position in vs->chpos for that cursor, and a completed
 * legacy load keeps the position of its read, run_view_once()): the position of the drain before (what it delivered, external audit F-50) belongs to the
 * cursor it ended at and is dropped with it, so the next read lists every row from the new cursor. */
static void vs_cursor(vstate_t *vs, uint64_t seq, bool valid) {
    vs->seq = seq;
    vs->seq_valid = valid;
    db_change_pos_init(&vs->chpos, seq);
    vs->pepoch[0] = '\0';                  /* (`store none`: the life of the server it was taken under is not known: the next load compares every zone) */
}

static void cov_clear(vstate_t *vs) {
    free(vs->cov);
    vs->cov = NULL;
    vs->ncov = 0;
}

/* what the open snapshot of a one-zone reload has read of the change log of domain id: the cursor, and (PostgreSQL) the transactions above it whose rows of
 * the zone it saw (dns_db_driver.h changes_cover).  0, or the driver's error */
static int cov_read(const ctx_t *x, int64_t id, uint64_t *m, uint64_t *xs, unsigned *nx) {
    *nx = 0;
    return x->drv->changes_cover ? x->drv->changes_cover(x->conn, id, m, xs, COV_XIDS, nx) : x->drv->changes_max(x->conn, m);
}

static int chg_cb(void *ud, const db_change_row_t *r) {
    ctx_t *x = ud;
    if (x->io && cov_covers(&x->io->vst[x->vslot], x->drv->changes_unsettled, r->domain_id, r->pos)) return 0;       /* a one-zone reload has read it */
    if (x->nchg >= x->cchg) {
        size_t nc = x->cchg ? x->cchg * 2 : 256;
        int64_t *n = realloc(x->chg, nc * sizeof(*n));
        if (!n) return x->oom = true;
        x->chg = n;
        x->cchg = nc;
    }
    x->chg[x->nchg++] = r->domain_id;
    return 0;
}

static int cmp_i64(const void *a, const void *b);

static bool chg_has(const ctx_t *x, int64_t id) {
    return x->nchg && bsearch(&id, x->chg, x->nchg, sizeof(int64_t), cmp_i64) != NULL;
}

/* 0.6.0 item C: does the zone have the metadata X-KARIDNS-SIGNER=1 (the kind without regard to case, the value exactly "1": the one rule of the signer, the WebAdmin,
 * karidns-zone and the monitoring views; review of 2026-12-11 R1-10: this copy also took " 1 ", which the signer never signs, so the loader held such a zone for ever) */
static int signer_meta_cb(void *ud, const db_meta_row_t *r) {
    bool *is = ud;
    if (r->kind && r->content && strcasecmp(r->kind, "X-KARIDNS-SIGNER") == 0 && strcmp(r->content, "1") == 0) *is = true;
    return 0;
}

/* the domain ids of the metadata rows X-KARIDNS-SIGNER=1 a scan goes over (a zone twice if it has two such rows) */
typedef struct idset { int64_t *v; size_t n, cap; bool oom; } idset_t;

static int signer_ids_cb(void *ud, const db_meta_row_t *r) {
    idset_t *s = ud;
    bool is = false;
    signer_meta_cb(&is, r);
    if (!is) return 0;
    if (s->n == s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 64;
        int64_t *nv = realloc(s->v, nc * sizeof(*nv));
        if (!nv) return s->oom = true;
        s->v = nv;
        s->cap = nc;
    }
    s->v[s->n++] = r->domain_id;
    return 0;
}

/* Which of the zones x->zones[idx[k]] (ascending) have the metadata X-KARIDNS-SIGNER=1: yes[k].  One query per DB_IN_MAX zones where the driver has
 * scan_metadata_in (PostgreSQL), else one per zone.  0; -1 when out of memory; -2 when the read failed (*dberr: the driver's code, x->conn has the message).  On -1
 * and -2 no zone is one, and the caller must not send the zones as if none were the signer's: that would send a version the signer has not signed. */
static int zones_are_signers(const ctx_t *x, const int64_t *idx, size_t n, bool *yes, int *dberr) {
    const db_driver_t *drv = x->drv;
    idset_t s = {0};
    int rc = 0;
    memset(yes, 0, n * sizeof(*yes));
    if (drv->scan_metadata_in) {
        for (size_t pos = 0; pos < n && rc == 0 && !s.oom; pos += DB_IN_MAX) {
            size_t e = n - pos > DB_IN_MAX ? pos + DB_IN_MAX : n;
            int64_t ids[DB_IN_MAX];
            for (size_t k = pos; k < e; k++) ids[k - pos] = x->zones[idx[k]].id;
            rc = drv->scan_metadata_in(x->conn, ids, e - pos, signer_ids_cb, &s);
        }
    } else {
        for (size_t k = 0; k < n && rc == 0 && !s.oom; k++) {
            int64_t id = x->zones[idx[k]].id;
            rc = drv->scan_metadata(x->conn, &id, signer_ids_cb, &s);
        }
    }
    if (rc == 0 && !s.oom) {
        if (s.n > 1) qsort(s.v, s.n, sizeof(*s.v), cmp_i64);
        for (size_t k = 0; k < n; k++) {
            const int64_t id = x->zones[idx[k]].id;
            size_t lo = 0, hi = s.n;
            while (lo < hi) {
                size_t mid = lo + (hi - lo) / 2;
                if (s.v[mid] < id) lo = mid + 1;
                else hi = mid;
            }
            yes[k] = lo < s.n && s.v[lo] == id;
        }
    }
    free(s.v);
    if (s.oom) return -1;
    *dberr = rc;
    return rc != 0 ? -2 : 0;
}

static bool idset_has(const idset_t *s, int64_t id) {
    size_t lo = 0, hi = s ? s->n : 0;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (s->v[mid] < id) lo = mid + 1;
        else hi = mid;
    }
    return s && lo < s->n && s->v[lo] == id;
}

static int idset_add_cb(void *ud, int64_t id) {
    idset_t *s = ud;
    if (s->n == s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 64;
        int64_t *nv = realloc(s->v, nc * sizeof(*nv));
        if (!nv) return s->oom = true;
        s->v = nv;
        s->cap = nc;
    }
    s->v[s->n++] = id;
    return 0;
}

static int ids_are_signers(const ctx_t *x, const int64_t *ids, size_t n, bool *yes, bool own_snap);

/* 0.7 signer-wait (d): which zones wait for karidns-signer now, as the database says it (the signer's state, dns_db_driver.h signer_waiting(), and the metadata X-KARIDNS-SIGNER=1 as
 * ids_are_signers() reads it), ascending ids in *w (the caller frees w->v).  The first load of a loader (a start of it or of the server, or new sources), a pass of an auto batch and a diff
 * that keeps the holds (ctx_t.sigw_keep) hold them back as the auto batches do: the Backend keeps the signed version it has (its store, or its memory) instead of reading the version the signer has not signed.  A zone without a state row of the signer is not
 * held (the signer never signed it, or does not run: what is in the database was imported as it is).  own_snap: the caller holds no snapshot.  0 (no driver function, no table: none
 * waits), a database error (x->conn has the message), or SIGW_OOM (out of memory). */
#define SIGW_OOM (-100)                     /* signer_wait_set(): out of memory (a driver error is its own code) */
static int signer_wait_set(ctx_t *x, bool own_snap, idset_t *w, bool say) {
    memset(w, 0, sizeof(*w));
    if (!x->io || !x->io->cfg.signer_wait || !x->drv->signer_waiting) return 0;
    int rc = own_snap ? x->drv->begin_snapshot(x->conn) : 0;
    if (rc != 0) return rc;
    rc = x->drv->signer_waiting(x->conn, idset_add_cb, w);
    if (rc == DB_ERR_UNAVAILABLE) {
        rc = 0;
        w->n = 0;
    }
    if (rc == 0 && !w->oom && w->n) {
        bool *yes = malloc(w->n * sizeof(*yes));
        if (!yes) {
            w->oom = true;
        } else {
            rc = ids_are_signers(x, w->v, w->n, yes, false);
            if (rc == SIGW_OOM) {                 /* (out of memory: below, not a database error) */
                rc = 0;
                w->oom = true;
            }
            size_t k = 0;
            for (size_t i = 0; rc == 0 && !w->oom && i < w->n; i++)
                if (yes[i]) w->v[k++] = w->v[i];
            if (rc == 0 && !w->oom) w->n = k;
            free(yes);
        }
    }
    if (own_snap) {
        int ec = x->drv->end_snapshot(x->conn);
        if (rc == 0) rc = ec;
    }
    if (rc == 0 && w->oom) rc = SIGW_OOM;
    if (rc != 0) {
        free(w->v);
        memset(w, 0, sizeof(*w));
        return rc == DB_STOPPED ? SIGW_OOM : rc;
    }
    if (w->n && say)                       /* (a start says it as a WARNING; a pass of an auto batch, which repeats it, as a NOTICE) */
        lg(x->reconcile ? LOG_WARNING : LOG_NOTICE, "view '%s': %zu zone(s) of karidns-signer have a version in the database that the signer has not signed yet (karidns_signer_state): they wait for it, and the Backend "
                        "keeps serving the signed version it has (`karictl dbstatus` lists them)", x->io->vnames[x->vslot], w->n);
    return 0;
}

/* signer-wait: an auto batch (the change log, polling) holds back the zones of the signer; a reload request, `karictl reload` and a configuration without signer-wait do not */
static bool sigw_auto(const ctx_t *x) { return x->batch_kind == KDB_BATCH_AUTO && x->io && x->io->cfg.signer_wait; }

/* 0.7 signer-wait: the signer's state of the n zones in ids (any order): signer[i] (the metadata X-KARIDNS-SIGNER=1, ids_are_signers()), has_row[i] (a row in karidns_signer_state) and
 * waiting[i] (the rule of signer_waiting(): the zone waits for the signer), read with signer_state_in() in DB_IN_MAX chunks and the metadata of the zones it names, in one snapshot (own_snap:
 * one of its own, else the caller's).  A driver or a database without the signer's state: no row and nothing waits, the metadata is read for every zone.  0, SIGW_OOM (out of memory), or a
 * database error (x->conn has the message). */
typedef struct { int64_t *id; uint8_t *f; size_t n, cap; bool oom; } sigst_t;
static int sigst_cb(void *ud, int64_t id, bool has_state, bool waiting) {
    sigst_t *s = ud;
    if (s->n == s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 64;
        int64_t *ni = realloc(s->id, nc * sizeof(*ni));
        if (ni) s->id = ni;
        uint8_t *nf = ni ? realloc(s->f, nc) : NULL;
        if (nf) s->f = nf;
        if (!ni || !nf) return s->oom = true;
        s->cap = nc;
    }
    s->id[s->n] = id;
    s->f[s->n++] = (uint8_t)((has_state ? 1u : 0u) | (waiting ? 2u : 0u));
    return 0;
}
static int ids_are_signers(const ctx_t *x, const int64_t *ids, size_t n, bool *yes, bool own_snap);
static int signer_state_of(ctx_t *x, const int64_t *ids, size_t n, bool own_snap, bool *signer, bool *has_row, bool *waiting) {
    memset(signer, 0, n * sizeof(*signer));
    memset(has_row, 0, n * sizeof(*has_row));
    memset(waiting, 0, n * sizeof(*waiting));
    if (n == 0) return 0;
    int rc = own_snap ? x->drv->begin_snapshot(x->conn) : 0;
    if (rc != 0) return rc;
    sigst_t s = { 0 };
    bool avail = x->drv->signer_state_in != NULL;
    int64_t *sorted = malloc(n * sizeof(*sorted));             /* (the driver wants them ascending, and answers ascending: one call, the search below needs no sort) */
    if (!sorted) rc = SIGW_OOM;
    if (rc == 0 && avail) {
        memcpy(sorted, ids, n * sizeof(*sorted));
        qsort(sorted, n, sizeof(*sorted), cmp_i64);
        rc = x->drv->signer_state_in(x->conn, sorted, n, sigst_cb, &s);
        if (rc == DB_STOPPED && s.oom) rc = SIGW_OOM;
        if (rc == DB_ERR_UNAVAILABLE) {                          /* (no state table: nothing waits, every zone is asked about its metadata) */
            rc = 0;
            avail = false;
            s.n = 0;
        }
        for (size_t i = 1; rc == 0 && i < s.n; i++)
            if (s.id[i - 1] > s.id[i]) {                         /* (not in order: a driver that broke its word; nothing is taken from it) */
                rc = -1;
                lg(LOG_ERR, "internal error: signer_state_in() answered out of order");
            }
    }
    free(sorted);
    /* the zones the state call named have the metadata kind (or all of them, without the call): their value decides */
    int64_t *cand = rc == 0 ? malloc(n * sizeof(*cand)) : NULL;
    size_t *at = rc == 0 ? malloc(n * sizeof(*at)) : NULL;
    bool *yes = rc == 0 ? malloc(n * sizeof(*yes)) : NULL;
    if (rc == 0 && (!cand || !at || !yes)) rc = SIGW_OOM;
    size_t nc = 0;
    for (size_t i = 0; rc == 0 && i < n; i++) {
        size_t lo = 0, hi = s.n;
        while (lo < hi) {
            const size_t mid = lo + (hi - lo) / 2;
            if (s.id[mid] < ids[i]) lo = mid + 1;
            else hi = mid;
        }
        const bool named = lo < s.n && s.id[lo] == ids[i];
        if (named) {
            has_row[i] = (s.f[lo] & 1u) != 0;
            waiting[i] = (s.f[lo] & 2u) != 0;
        }
        if (named || !avail) {
            cand[nc] = ids[i];
            at[nc++] = i;
        }
    }
    if (rc == 0 && nc) {
        const int r2 = ids_are_signers(x, cand, nc, yes, false);
        if (r2 != 0) rc = r2;
        for (size_t k = 0; rc == 0 && k < nc; k++) signer[at[k]] = yes[k];
    }
    free(cand);
    free(at);
    free(yes);
    free(s.id);
    free(s.f);
    if (own_snap) {
        const int ec = x->drv->end_snapshot(x->conn);
        if (rc == 0) rc = ec;
    }
    return rc;
}

/* 0.8: a reload of every zone without the store protocol: the zones on the list that the signer has never signed (no state row: signer_wait_set() does not name them) wait as well, as in a reload of one
 * zone (one_waits()) and with the store (st_put_off()).  In the caller's snapshot.  0, or as signer_state_of(). */
static int listed_waits(ctx_t *x, const vstate_t *vs, idset_t *w) {
    if (!vs->nsigw) return 0;
    int64_t *ids = malloc(vs->nsigw * sizeof(*ids));
    bool *f = malloc(3 * vs->nsigw * sizeof(*f));
    size_t n = 0;
    int rc = ids && f ? 0 : SIGW_OOM;
    for (size_t i = 0; rc == 0 && i < vs->nsigw; i++)
        if (vs->sigw[i].name && !idset_has(w, vs->sigw[i].id)) ids[n++] = vs->sigw[i].id;
    if (rc == 0 && n) rc = signer_state_of(x, ids, n, false, f, f + n, f + 2 * n);
    const size_t before = w->n;
    for (size_t i = 0; rc == 0 && i < n; i++)
        if (f[i] && !f[n + i] && idset_add_cb(w, ids[i]) != 0) rc = SIGW_OOM;
    if (w->n > before) qsort(w->v, w->n, sizeof(*w->v), cmp_i64);
    free(ids);
    free(f);
    return rc;
}
/* 0.8: does the version of a zone of the signer (the caller has read its metadata) wait for the signer, in the caller's snapshot?  Only for a reload of one zone that holds (hold_one).  A zone
 * without a state row (the signer has never signed it here) waits when an auto batch has listed it, as in a reload of every zone.  0, or as signer_state_of(). */
static int one_waits(ctx_t *x, const vstate_t *vs, int64_t id, bool *wait) {
    bool signer = false, has_row = false, waiting = false;
    *wait = false;
    if (!x->hold_one) return 0;
    const int rc = signer_state_of(x, &id, 1, false, &signer, &has_row, &waiting);
    if (rc == 0) *wait = signer && (has_row ? waiting : sigw_has(vs, id));
    return rc;
}
/* 0.7 signer-wait: the server serves an old version of a zone of the signer for longer than SIGW_STUCK_MS: a WARNING per view at most every SIGW_STUCK_MS.  Either the zone has waited all that time (a stopped or
 * failing signer; the version it signed last keeps serving, also across restarts), or (0.8) it was signed, once or often, and changed again each time before the server had read it.  The time counts from the first
 * change that is not served, so that a zone that has not changed for a year does not warn at its next change.  KARIDNS_SIGNER_STUCK_MS (a test switch) sets the time. */
#define SIGW_STUCK_MS (3600 * 1000)
static int64_t g_sigw_stuck_ms = SIGW_STUCK_MS;
#define WAS_MAX 100000                      /* entries of vstate_t.was; a zone more is not remembered: its time begins anew */
static struct sigwas *was_find(const vstate_t *vs, int64_t id, size_t *at) {
    size_t lo = 0, hi = vs->nwas;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        if (vs->was[mid].id < id) lo = mid + 1;
        else hi = mid;
    }
    if (at) *at = lo;
    return lo < vs->nwas && vs->was[lo].id == id ? &vs->was[lo] : NULL;
}
static void was_clean(vstate_t *vs, int64_t now) {
    size_t w = 0;
    for (size_t i = 0; i < vs->nwas; i++)
        if (vs->was[i].left && now - vs->was[i].left < g_sigw_stuck_ms) vs->was[w++] = vs->was[i];
    vs->nwas = w;
    vs->was_dead = 0;
}
static void was_drop(vstate_t *vs, struct sigwas *e) {
    if (!e->left) return;
    e->left = 0;                                             /* (as sigw_del(): the list is compacted when half of it is dead) */
    if (++vs->was_dead * 2 > vs->nwas) was_clean(vs, dns_mono_ms());
}
/* the zone is deleted: nothing of it is remembered (SQLite3 gives the greatest id out again, and the generations of the new zone begin at 0) */
static void was_gone(vstate_t *vs, int64_t id) {
    struct sigwas *const e = was_find(vs, id, NULL);
    if (e) was_drop(vs, e);
}
/* a zone leaves the list of those that wait: how long the server has had an old version is kept, for a zone that comes back.  Only where the Backend can be asked (else its body is in the batch that lets it go) and
 * the version is known.  Out of memory: it begins anew */
static void was_put(const struct lio *io, vstate_t *vs, const struct sigw *g) {
    if (!io->cfg.store_proto || !io->cfg.served || !g->old_gen) return;
    size_t k;
    struct sigwas *e = was_find(vs, g->id, &k);
    if (!e) {
        if (vs->nwas == vs->cwas) {
            if (vs->nwas >= WAS_MAX) return;
            const size_t nc = vs->cwas ? vs->cwas * 2 : 64;
            struct sigwas *const n = realloc(vs->was, nc * sizeof(*n));
            if (!n) return;
            vs->was = n;
            vs->cwas = nc;
        }
        e = &vs->was[k];
        memmove(e + 1, e, (vs->nwas++ - k) * sizeof(*e));
    } else if (!e->left) {
        vs->was_dead--;
    }
    *e = (struct sigwas){ .id = g->id, .left = dns_mono_ms(), .since = g->old_since, .gen = g->old_gen, .at = g->old_at };
}
/* a zone begins to wait, for the version (gen, at) (gen 0: not known) */
static void sigw_begin(vstate_t *vs, struct sigw *g, uint64_t gen, uint64_t at) {
    const int64_t now = dns_mono_ms();
    g->since = g->old_since = now;
    g->gen = g->old_gen = gen;
    g->at = g->old_at = at;
    g->mark = 0;
    struct sigwas *const e = was_find(vs, g->id, NULL);
    if (!e || !e->left) return;
    if (now - e->left < g_sigw_stuck_ms && gen >= e->gen) {      /* (a lower generation: deleted and made again between two looks at the change log) */
        g->old_since = e->since;
        g->old_gen = e->gen;
        g->old_at = e->at;
    }
    was_drop(vs, e);
}
/* a pass over the database (another one, a gap in its change log): the generations can be of the database before.  What waits goes on waiting, and the time before is forgotten */
static void was_forget(vstate_t *vs) {
    vs->nwas = vs->was_dead = 0;
    vs->sk_on = false;
    for (size_t i = 0; i < vs->nsigw; i++) {
        struct sigw *const g = &vs->sigw[i];
        g->old_since = g->since;
        g->gen = g->old_gen = g->at = g->old_at = 0;
    }
}
/* the zone waits now, not for as long as that, but the server can have had an old version for as long */
static bool sk_maybe(const struct sigw *g, int64_t now) { return g->name && g->old_since < g->since && now - g->old_since >= g_sigw_stuck_ms && now - g->since < g_sigw_stuck_ms; }

static void sigw_stuck_say(struct lio *io, size_t slot) {
    vstate_t *const vs = &io->vst[slot];
    const int64_t now = dns_mono_ms();
    size_t old = 0, oi = 0;
    for (size_t i = 0; i < vs->nsigw; i++)
        if (vs->sigw[i].name && now - vs->sigw[i].since >= g_sigw_stuck_ms) {
            if (!old || vs->sigw[i].since < vs->sigw[oi].since) oi = i;
            old++;
        }
    if (!old && !vs->sk_n) return;
    vs->sigw_warned = now;
    if (old) {
        char shown[100];
        clean_reason(vs->sigw[oi].name, shown, sizeof(shown));
        lg(LOG_WARNING, "%sview '%s': %zu zone(s) have waited for karidns-signer for more than %lld s (the longest: %s, %lld s): it has not signed their latest version in that time; the version it signed last keeps "
                        "serving (check the signer: karidns_signer_monitor, its log; `signer-wait no;` serves changes unsigned)",
           server_code("(db.signer.stuck) "), io->vnames[slot], old, (long long)(g_sigw_stuck_ms / 1000), shown, (long long)((now - vs->sigw[oi].since) / 1000));
    }
    if (vs->sk_n)
        lg(LOG_WARNING, "%sview '%s': %zu zone(s) have been served from an old version for more than %lld s (the longest: %s, %lld s): karidns-signer signs them, but they change again each time before the server has "
                        "read the signed version (change them less often, in fewer and bigger steps)",
           server_code("(db.signer.stuck) "), io->vnames[slot], vs->sk_n, (long long)(g_sigw_stuck_ms / 1000), vs->sk_name, (long long)((now - vs->sk_since) / 1000));
}
static void sigw_stuck_check(struct lio *io) {
    const int64_t now = dns_mono_ms();
    for (size_t s = 0; s < io->nvn; s++) {
        vstate_t *vs = &io->vst[s];
        if (vs->nwas && now >= vs->was_next) {
            was_clean(vs, now);
            vs->was_next = now + (g_sigw_stuck_ms < 60000 ? g_sigw_stuck_ms : 60000);
        }
        sigw_clean(vs);
        if (vs->sk_on && !(io->cfg.store_proto && io->cfg.served)) vs->sk_on = false;
        if (!vs->nsigw || vs->sk_on || (vs->sigw_warned && now - vs->sigw_warned < g_sigw_stuck_ms)) continue;
        bool old = false, ask = false;
        for (size_t i = 0; i < vs->nsigw; i++) {
            old |= now - vs->sigw[i].since >= g_sigw_stuck_ms;
            ask |= sk_maybe(&vs->sigw[i], now);
        }
        vs->sk_n = 0;
        if (ask && io->cfg.store_proto && io->cfg.served) {      /* the Backend says whether it has installed something in between: sk_run() */
            vs->sk_on = true;
            vs->sk_id = 0;
        } else if (old) {
            sigw_stuck_say(io, s);
        }
    }
}
/* The question before the warning: does the server have the version that the zone began to wait for, or a newer one?  Then the time counts from the wait after it.  One message at a time, as sv_run(), before those
 * of the reload requests.  0, or -1 (fatal) */
static int sk_run(ctx_t *x, struct lio *io) {
    if (!io->cfg.store_proto || !io->cfg.served || io->sv_seq) return 0;
    const int64_t now = dns_mono_ms();
    for (size_t slot = 0; slot < io->nvn; slot++) {
        vstate_t *const vs = &io->vst[slot];
        if (!vs->sk_on) continue;
        size_t n = 0;
        for (size_t i = 0; i < vs->nsigw && n < KDB_SERVED_MAX; i++) {
            struct sigw *const g = &vs->sigw[i];
            char canon[DNS_NAME_TEXT_SIZE];
            if (g->id <= vs->sk_id || !sk_maybe(g, now)) continue;
            if (!pdns_canonical_zone_name(g->name, canon)) {
                g->old_since = g->since;
                continue;
            }
            if (n == 0) {
                (void)kdb_enc_begin(&x->enc, KDB_T_SERVED_ASK);
                (void)kdb_enc_u64(&x->enc, 1, io->sv_last + 1);
                (void)kdb_enc_str(&x->enc, 2, io->vnames[slot]);
            }
            (void)kdb_enc_nest_begin(&x->enc, 4);
            (void)kdb_enc_i64(&x->enc, 1, g->id);
            (void)kdb_enc_name(&x->enc, 2, canon);
            (void)kdb_enc_u64(&x->enc, 3, g->old_gen);
            (void)kdb_enc_u64(&x->enc, 4, g->old_at);
            (void)kdb_enc_u8(&x->enc, 5, KDB_EF_STAMPED);
            (void)kdb_enc_nest_end(&x->enc);
            io->sv_q[n].id = g->id;
            io->sv_q[n].gen = g->old_gen;
            io->sv_q[n].at = g->old_at;
            io->sv_q[n].since = g->old_since;
            clean_reason(g->name, io->sv_q[n++].shown, sizeof(io->sv_q[0].shown));
        }
        if (n == 0) {                                        /* (every one was asked about, or waits no more) */
            vs->sk_on = false;
            sigw_stuck_say(io, slot);
            continue;
        }
        io->sv_sk = true;
        io->sv_slot = slot;
        io->sv_nq = n;
        io->sv_seq = ++io->sv_last;
        if (kdb_enc_end(&x->enc) != 0 || send_enc(x) != 0) return -1;
        return 0;
    }
    return 0;
}
static void sk_answer(vstate_t *vs, struct lio *io, const kdb_msg_t *m) {
    kdb_iter_t it;
    kdb_served_entry_t e;
    kdb_served_entries(m, &it);
    for (size_t i = 0; i < io->sv_nq && kdb_served_next(&it, &e); i++) {
        const int64_t id = io->sv_q[i].id;
        vs->sk_id = id;
        if (e.state == KDB_SV_HELD || e.state == KDB_SV_PENDING) {
            if (!vs->sk_n++ || io->sv_q[i].since < vs->sk_since) {
                vs->sk_since = io->sv_q[i].since;
                memcpy(vs->sk_name, io->sv_q[i].shown, sizeof(vs->sk_name));
            }
            continue;
        }
        /* installed (or gone, or refused, which the Backend has said): the time counts from the wait after it */
        size_t lo = 0, hi = vs->nsigw;
        while (lo < hi) {
            const size_t mid = lo + (hi - lo) / 2;
            if (vs->sigw[mid].id < id) lo = mid + 1;
            else hi = mid;
        }
        struct sigw *const g = lo < vs->nsigw && vs->sigw[lo].id == id && vs->sigw[lo].name ? &vs->sigw[lo] : NULL;
        struct sigwas *const w = g ? NULL : was_find(vs, id, NULL);
        if (g && g->old_gen == io->sv_q[i].gen && g->old_at == io->sv_q[i].at) {
            g->old_since = g->since;
            g->old_gen = g->gen;
            g->old_at = g->at;
        } else if (w && w->gen == io->sv_q[i].gen && w->at == io->sv_q[i].at) {
            was_drop(vs, w);
        }
    }
}

static int meta_cb(void *ud, const db_meta_row_t *r) {
    mset_t *m = ud;
    if (m->n >= m->cap) {
        size_t nc = m->cap ? m->cap * 2 : 256;
        meta_t *nms = realloc(m->v, nc * sizeof(*nms));
        if (!nms) return m->oom = true;
        m->v = nms;
        m->cap = nc;
    }
    meta_t *e = &m->v[m->n];
    e->domain_id = r->domain_id;
    const char *const content = r->bad ? r->bad : r->content;
    e->bad = r->bad != NULL;
    e->kind = r->kind ? strdup(r->kind) : NULL;
    e->content = content ? strdup(content) : NULL;
    if ((r->kind && !e->kind) || (content && !e->content)) {
        free(e->kind);
        free(e->content);
        return m->oom = true;
    }
    m->n++;
    return 0;
}

/* forget the rows, keep the array */
static void mset_reset(mset_t *m) {
    for (size_t i = 0; i < m->n; i++) {
        free(m->v[i].kind);
        free(m->v[i].content);
    }
    m->n = 0;
    m->oom = false;
}

static void mset_free(mset_t *m) {
    mset_reset(m);
    free(m->v);
    memset(m, 0, sizeof(*m));
}

static int key_cb(void *ud, int64_t id) {
    ctx_t *x = ud;
    if (x->nk >= x->kcap) {
        size_t nc = x->kcap ? x->kcap * 2 : 64;
        int64_t *nk = realloc(x->keys, nc * sizeof(*nk));
        if (!nk) return x->oom = true;
        x->keys = nk;
        x->kcap = nc;
    }
    x->keys[x->nk++] = id;
    return 0;
}

static int cmp_i64(const void *a, const void *b) {
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return x < y ? -1 : x > y;
}

/* The keys of the zones this pass reads: the whole table when the pass is a bulk one (most zones are read anyway), else only those of the
 * zones in wl (a fetch, a batch, a lookup, a one-zone reload: cryptokeys has two rows for each signed zone, and a fetch must not scan them all). */
static int load_keys(ctx_t *x, bool bulk) {
    const db_driver_t *drv = x->drv;
    int rc = 0;
    if (bulk || !drv->zones_with_keys_in) {
        rc = drv->zones_with_keys(x->conn, key_cb, x);
    } else {
        int64_t ids[DB_IN_MAX];
        for (size_t pos = 0; pos < x->nwl && rc == 0;) {
            size_t n = 0;
            while (n < DB_IN_MAX && pos < x->nwl) ids[n++] = x->zones[x->wl[pos++]].id;
            rc = drv->zones_with_keys_in(x->conn, ids, n, key_cb, x);
        }
    }
    qsort(x->keys, x->nk, sizeof(int64_t), cmp_i64);
    return rc;
}

static bool zone_has_keys(const ctx_t *x, int64_t id) {
    return x->nk && bsearch(&id, x->keys, x->nk, sizeof(int64_t), cmp_i64) != NULL;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* one zone                                                                                                       */
/* ------------------------------------------------------------------------------------------------------------- */

/* The request id a message about this zone carries: in a batch of fetch requests (x->fb) the request the zone answers, else the one request of the fetch. */
static uint64_t zreq(const ctx_t *x, const zinfo_t *zi) {
    return x->fb && zi->bidx ? x->fb->rq[zi->bidx - 1].id : x->fetch_req;
}

static void lg_refused(const char *view, const char *zone, const char *why);
static uint8_t zone_sec_kind(const char *type);
/* The ZONE_FAILED of a zone the loader cannot give the Backend (the Backend refuses any name but the canonical one: a
 * name that cannot be written as one is only reported on stderr / syslog). */
static int send_failed(ctx_t *x, const zinfo_t *zi, const char *reason) {
    char name[DNS_NAME_TEXT_SIZE], why[260], shown[210];
    clean_reason(zi->name ? zi->name : "(NULL)", shown, sizeof(shown));
    if (x->fetch) {                 /* (one row of karidns_profiles can refuse a million zones, which are read again and again) */
        char t[640];
        snprintf(t, sizeof(t), "domains.id %lld: %s", (long long)zi->id, reason ? reason : "no reason given");
        lg_refused(x->ref_vname, zi->canon ? zi->canon : shown, t);
    } else {
        lg(LOG_ERR, "%szone '%s' (domains.id %lld): %s", server_code("(db.zone.rejected) "), shown, (long long)zi->id, reason);
    }
    if (x->io && !x->fetch) fz_add(&x->io->fz, x->view, zi->name, reason, reason ? strlen(reason) : 0);       /* B11: failed_zones (also a name the stream cannot carry) */
    if (!pdns_canonical_zone_name(zi->name, name)) {
        lg(LOG_ERR, "the zone name is not a valid domain name; not written to the stream");
        x->n_unwritten++;
        return 0;
    }
    if (x->io && !x->fetch) {       /* the Backend keeps its last good version; offer the zone again at the next load */
        inv_ent_t *e = x->io->cfg.store_proto ? inv_find(&x->io->inv, x->vslot, name) : inv_get(&x->io->inv, x->vslot, name);
        if (e && e->known) {
            e->dirty = true;
        } else if (e) {
            e->refused = true;
            e->source_id = zi->id;
        }
    }
    x->n_failed++;
    clean_reason(reason, why, sizeof(why));
    const uint8_t kind = zone_sec_kind(zi->type);
    if (kdb_enc_begin(&x->enc, KDB_T_ZONE_FAILED) != 0 || kdb_enc_u16(&x->enc, 1, x->view) != 0 ||
        kdb_enc_name(&x->enc, 2, name) != 0 || kdb_enc_i64(&x->enc, 3, zi->id) != 0 || kdb_enc_str(&x->enc, 4, why) != 0 ||
        (x->fetch && kdb_enc_u64(&x->enc, 5, zreq(x, zi)) != 0) ||
        (kind != KDB_ZK_PRIMARY && x->io && !x->fetch && x->io->cfg.catprod && kdb_enc_u8(&x->enc, 7, kind) != 0) || kdb_enc_end(&x->enc) != 0)
        return -1;
    fw_lock(x);
    int rc = send_enc(x);
    fw_unlock(x);
    return rc;
}

/* B7b: a SLAVE zone is a secondary (its masters are domains.master, its data comes by zone transfer, never from `records`); a
 * CONSUMER is a catalog consumer (the existing catalog secondary support: the member zones it lists are created and
 * transferred from the same masters).  Both are sent as ZONE_BEGIN without data (design 1.4); the Backend keeps the transferred
 * data in memory only.  0 = a zone with rows (NATIVE / MASTER). */
static uint8_t zone_sec_kind(const char *type) {
    if (type && strcasecmp(type, "SLAVE") == 0) return KDB_ZK_SECONDARY;
    if (type && strcasecmp(type, "CONSUMER") == 0) return KDB_ZK_CATALOG;
    return KDB_ZK_PRIMARY;
}

/* 0.8 A10: a catalog producer: its zone is made from its own SOA and NS rows and the members (producers_load()), so its other rows are not read as the zone's rows */
static bool zinfo_is_producer(const zinfo_t *zi) { return zi->type && strcasecmp(zi->type, "PRODUCER") == 0; }

/* no rows of `records` (and no extension rows) are read for this zone: a secondary zone, a catalog producer, or a zone that is sent as a summary (D1a milestone 4) */
static bool zinfo_no_rows(const zinfo_t *zi) {
    return zone_sec_kind(zi->type) != KDB_ZK_PRIMARY || zi->summary || zinfo_is_producer(zi);
}

static const char *zone_type_reason(const char *type) {
    if (!type) return "domains.type is NULL";
    if (strcasecmp(type, "NATIVE") == 0 || strcasecmp(type, "MASTER") == 0) return NULL;
    if (strcasecmp(type, "SLAVE") == 0 || strcasecmp(type, "CONSUMER") == 0) return NULL;      /* B7b: see zone_sec_kind() */
    if (strcasecmp(type, "PRODUCER") == 0) return NULL;                                      /* 0.8 A10: the catalog is made from the database (producers_load(), convert_zone()) */
    return "unsupported domains.type";
}

/* ---------------------------------------------------------------------------------------------------------------------------------- */
/* 0.8 A10: catalog zone producers (RFC 9432).  The zone P of type PRODUCER is made from its own SOA and apex NS rows and from the members: the domains whose
 * `catalog` names P, of type MASTER or PRODUCER (what PowerDNS 5.1.4 lists), that the view serves (pdns_catalog_t, dns_pdns_reader.c).  It goes to the Backend as any
 * primary zone (a zone image); the Backend checks it as a catalog (KDB_ZF_CATALOG_PRODUCED).
 *
 * What the loader keeps of a producer for the life of its process (pcent_t): the digest of the content that was made last (without the serial), the serial it was given, and the
 * ids of its members.  The serial rule (RFC 1982): the content of the catalog is what it was, the serial is what it was; the content moved (or the database's own serial for the
 * SOA went ahead): max (database serial, the serial the Backend has + 1, the clock).  A loader that starts again has no digest: the Backend's version (the inventory of the
 * legacy protocol, FETCH_REQ tag 10 of the store protocol) is the serial to go on from, and the first version it makes is a new one (at most one more change of the serial than
 * there was a change of the content).  The member ids tell which changes of the change log are the catalog's: a member that left or changed, and, by domains.catalog of the
 * changed domains, a member that came (producers_affected()).  No change of the schema or the triggers.
 * ---------------------------------------------------------------------------------------------------------------------------------- */
static const char *x_vname(const ctx_t *x);     /* the name of the view being read (the key of what the process keeps of a producer) */
typedef struct pcent {
    char vname[256];
    int64_t id;
    char name[DNS_NAME_TEXT_SIZE];       /* canonical absolute */
    bool have;                           /* digest and serial are those of a version that was made */
    uint8_t digest[KDB_DIGEST_LEN];
    uint32_t serial;
    int64_t *mids;                       /* the members of the last read, ascending */
    size_t nmids;
    int64_t made_ms;                     /* (CLOCK_MONOTONIC) when the content last changed */
    int64_t scanned_ms;                  /* (CLOCK_MONOTONIC) when the members were last read (producer_stamp(), producer_read()): a record-only churn re-reads them as often as the content moves,
                                          * so the bound of CAT_REGEN_MS counts from the later of the two (H3) */
    uint64_t stamp;                      /* the member part of the stamp of that read (stamp_ok), for the entry that producers_prime() asks for (H1) */
    bool stamp_ok;
    bool deferred;                       /* a change of the members was put off (producers_affected()): in memory only, so the first drain of a process sends an entry for every catalog (H1) */
} pcent_t;
static pthread_mutex_t g_pc_lock = PTHREAD_MUTEX_INITIALIZER;
static pcent_t *g_pc;
static size_t g_npc, g_cpc;

/* the entry of (view, producer), made when asked; the caller holds g_pc_lock.  NULL: out of memory */
static pcent_t *pc_get(const char *vname, int64_t id, const char *name, bool create) {
    for (size_t i = 0; i < g_npc; i++)
        if (g_pc[i].id == id && strcmp(g_pc[i].vname, vname) == 0) {
            if (name && strcmp(g_pc[i].name, name) != 0) {          /* renamed: the digest has the name in it */
                snprintf(g_pc[i].name, sizeof(g_pc[i].name), "%s", name);
                g_pc[i].have = false;
            }
            return &g_pc[i];
        }
    if (!create) return NULL;
    if (g_npc == g_cpc) {
        size_t nc = g_cpc ? g_cpc * 2 : 8;
        pcent_t *n = realloc(g_pc, nc * sizeof(*n));
        if (!n) return NULL;
        g_pc = n;
        g_cpc = nc;
    }
    pcent_t *e = &g_pc[g_npc++];
    memset(e, 0, sizeof(*e));
    snprintf(e->vname, sizeof(e->vname), "%s", vname);
    e->id = id;
    snprintf(e->name, sizeof(e->name), "%s", name ? name : "");
    return e;
}

/* what a read of the members found: their ids, for producers_affected() */
static void pc_note_members(const char *vname, int64_t id, const char *name, const pdns_catalog_t *cat);
static void pc_note_members(const char *vname, int64_t id, const char *name, const pdns_catalog_t *cat) {
    int64_t *ids = NULL;
    size_t n = 0;
    if (pdns_catalog_member_ids(cat, &ids, &n) != 0) return;                     /* (out of memory: the old ids stay) */
    pthread_mutex_lock(&g_pc_lock);
    pcent_t *e = pc_get(vname, id, name, true);
    if (e) {
        free(e->mids);
        e->mids = ids;
        e->nmids = n;
        e->scanned_ms = dns_mono_ms();
        e->stamp_ok = false;
    } else {
        free(ids);
    }
    pthread_mutex_unlock(&g_pc_lock);
}

/* a domain that is no catalog producer (any more: deleted, another type, not this view's) is forgotten, so that pc_any() is false once the last producer is gone and the drain stops asking (L3) */
static void pc_forget(const char *vname, int64_t id) {
    pthread_mutex_lock(&g_pc_lock);
    for (size_t i = 0; i < g_npc; i++)
        if (g_pc[i].id == id && strcmp(g_pc[i].vname, vname) == 0) {
            free(g_pc[i].mids);
            memmove(&g_pc[i], &g_pc[i + 1], (g_npc - i - 1) * sizeof(g_pc[0]));
            g_npc--;
            break;
        }
    pthread_mutex_unlock(&g_pc_lock);
}

/* The serial of a catalog of this content (see above).  *changed: the content is not the one that was made last (or none was made by this process): the caller says what is wrong with it.
 * --check does not remember anything (the serial it shows is the database's). */
static void producer_serial(const ctx_t *x, const zinfo_t *zi, const pdns_catalog_t *cat, uint32_t *serial, bool *changed) {
    uint32_t dbs = 0;
    (void)pdns_catalog_db_serial(cat, &dbs);
    if (x->check) {
        *serial = dbs;
        *changed = true;
        return;
    }
    const uint8_t *dg = pdns_catalog_digest(cat);
    char canon[DNS_NAME_TEXT_SIZE];
    if (!zi->canon && !pdns_canonical_zone_name(zi->name, canon)) canon[0] = '\0';
    const char *name = zi->canon ? zi->canon : canon;
    pthread_mutex_lock(&g_pc_lock);
    pcent_t *e = pc_get(x_vname(x), zi->id, name, true);
    if (!e) {                                                       /* (out of memory: the serial of the database and the clock, which a later version moves) */
        pthread_mutex_unlock(&g_pc_lock);
        *serial = pdns_catalog_next_serial(dbs, false, 0, (uint32_t)time(NULL));
        *changed = true;
        return;
    }
    if (e->have && memcmp(e->digest, dg, KDB_DIGEST_LEN) == 0 && !pdns_serial_gt(dbs, e->serial)) {
        *serial = e->serial;
        *changed = false;
    } else {
        bool have_cur = e->have;
        uint32_t cur = e->serial;
        if (zi->g_ok && (!have_cur || pdns_serial_gt(zi->g_serial, cur))) {      /* the Backend has a version: the serial goes on from it */
            have_cur = true;
            cur = zi->g_serial;
        }
        *serial = pdns_catalog_next_serial(dbs, have_cur, cur, (uint32_t)time(NULL));
        e->have = true;
        memcpy(e->digest, dg, KDB_DIGEST_LEN);
        e->serial = *serial;
        e->made_ms = dns_mono_ms();
        e->deferred = false;
        *changed = true;
    }
    pthread_mutex_unlock(&g_pc_lock);
}

/* the catalogs of this read, by domain id */
static lprod_t *producer_find(const ctx_t *x, int64_t id) {
    for (size_t i = 0; i < x->nprods; i++)
        if (x->prods[i].id == id) return &x->prods[i];
    return NULL;
}

static void producers_free(ctx_t *x) {
    for (size_t i = 0; i < x->nprods; i++) {
        pdns_catalog_free(x->prods[i].cat);
        free(x->prods[i].err);
    }
    free(x->prods);
    x->prods = NULL;
    x->nprods = x->cprods = 0;
}

static int db_err(ctx_t *x, int rc, const char *what);

static bool pc_any(void) {
    pthread_mutex_lock(&g_pc_lock);
    const bool any = g_npc != 0;
    pthread_mutex_unlock(&g_pc_lock);
    return any;
}

typedef struct { pdns_catalog_t *cat; bool oom; char bad[DB_ERRLEN]; } pr_own_t;
static int pr_rec_cb(void *ud, int64_t did, const db_record_row_t *row) {
    pr_own_t *o = ud;
    (void)did;
    if (row->bad) {
        if (!o->bad[0]) snprintf(o->bad, sizeof(o->bad), "%s", row->bad);
        return 0;
    }
    if (pdns_catalog_add_own(o->cat, row) != 0) {
        o->oom = true;
        return 1;
    }
    return 0;
}

typedef struct {
    pdns_catalog_t *cat;
    const char *pcanon;                 /* the producer's canonical name */
    int64_t *ids;                       /* collect: the domains that name the catalog */
    size_t n, cap;
    bool collect;
    const int64_t *excl;                /* not this view's (the mapping), ascending */
    size_t nexcl;
    bool oom;
} pr_mem_t;
static int pr_mem_cb(void *ud, const db_member_row_t *row) {
    pr_mem_t *m = ud;
    if (m->collect) {
        char cat[DNS_NAME_TEXT_SIZE];
        if (row->zone.bad || !row->zone.catalog || !pdns_canonical_zone_name(row->zone.catalog, cat) || strcasecmp(cat, m->pcanon) != 0) return 0;
        if (m->n == m->cap) {
            size_t nc = m->cap ? m->cap * 2 : 256;
            int64_t *ni = realloc(m->ids, nc * sizeof(*ni));
            if (!ni) return m->oom = true;
            m->ids = ni;
            m->cap = nc;
        }
        m->ids[m->n++] = row->zone.id;
        return 0;
    }
    if (m->nexcl && bsearch(&row->zone.id, m->excl, m->nexcl, sizeof(int64_t), cmp_i64)) return 0;
    if (pdns_catalog_add_member(m->cat, row) != 0) return m->oom = true;
    return 0;
}

typedef struct { const char *view; int64_t *ex; size_t n, cap; int64_t cur; bool has, mine, oom; } pr_map_t;
static void pr_map_end(pr_map_t *m) {
    if (m->has && !m->mine) {
        if (m->n == m->cap) {
            size_t nc = m->cap ? m->cap * 2 : 256;
            int64_t *ne = realloc(m->ex, nc * sizeof(*ne));
            if (!ne) {
                m->oom = true;
                return;
            }
            m->ex = ne;
            m->cap = nc;
        }
        m->ex[m->n++] = m->cur;
    }
    m->has = m->mine = false;
}
static int pr_map_cb(void *ud, int64_t did, const char *vn) {
    pr_map_t *m = ud;
    if (m->has && did != m->cur) pr_map_end(m);
    m->cur = did;
    m->has = true;
    if (!vn || strcasecmp(vn, m->view) == 0) m->mine = true;       /* (a mapping that is no value keeps the zone: apply_mapping()) */
    return m->oom ? 1 : 0;
}

/* The catalog of one producer: its SOA and NS rows, and the members the view serves (the rule of apply_mapping(): a domain without a row of karidns_domain_views, or with a row for this view).
 * members_only: the member list alone (the stamp of the producer in the store protocol: its own rows are in the stamp of the zone itself).  0 (lp->cat, or lp->err: the catalog cannot be made),
 * or an EXIT_* status (a database error; x->errtext). */
static int producer_read_in(ctx_t *x, const zinfo_t *zi, bool members_only, lprod_t *lp) {
    const int64_t t_start = dns_mono_ms();
    lp->id = zi->id;
    lp->cat = NULL;
    lp->err = NULL;
    if (!zi->name || !x->drv->scan_catalog_members) {
        lp->err = strdup(!zi->name ? "domains.name is NULL" : "this database driver cannot make catalog zones");
        return lp->err ? 0 : (x->oom = true, EXIT_ERROR);
    }
    pdns_catalog_t *cat = pdns_catalog_new(zi->name);
    if (!cat) {
        char tmp[DNS_NAME_TEXT_SIZE];
        lp->err = strdup(pdns_canonical_zone_name(zi->name, tmp) ? "out of memory" : "the catalog zone name is not a valid domain name");
        if (!lp->err) x->oom = true;
        return lp->err ? 0 : EXIT_ERROR;
    }
    int rc = 0, status = 0;
    if (!members_only) {
        pr_own_t own = { cat, false, "" };
        rc = x->drv->scan_records(x->conn, &zi->id, pr_rec_cb, &own);
        if (own.oom) {
            x->oom = true;
            status = EXIT_ERROR;
            goto fail;
        }
        if (rc != 0 && rc != DB_STOPPED) {
            status = db_err(x, rc, "reading the rows of a catalog producer");
            goto fail;
        }
        if (own.bad[0]) {
            lp->err = strdup(own.bad);
            if (!lp->err) {
                x->oom = true;
                status = EXIT_ERROR;
            }
            goto fail;
        }
    }
    pr_mem_t mm = { cat, NULL, NULL, 0, 0, false, NULL, 0, false };
    char pcanon[DNS_NAME_TEXT_SIZE];
    if (!pdns_canonical_zone_name(zi->name, pcanon)) pcanon[0] = '\0';
    mm.pcanon = pcanon;
    int64_t *excl = NULL;
    size_t nexcl = 0;
    if (x->map_view && x->drv->scan_domain_views_in) {          /* the mapping first: the domains that name the catalog, then which of them another view has */
        mm.collect = true;
        rc = x->drv->scan_catalog_members(x->conn, zi->name, pr_mem_cb, &mm);
        mm.collect = false;
        if (mm.oom) {
            x->oom = true;
            status = EXIT_ERROR;
            free(mm.ids);
            goto fail;
        }
        if (rc != 0 && rc != DB_STOPPED) {
            status = db_err(x, rc, "reading the members of a catalog producer");
            free(mm.ids);
            goto fail;
        }
        pr_map_t pm;
        memset(&pm, 0, sizeof(pm));
        pm.view = x->map_view;
        for (size_t pos = 0; pos < mm.n && rc == 0 && !pm.oom; pos += DB_IN_MAX) {
            rc = x->drv->scan_domain_views_in(x->conn, mm.ids + pos, mm.n - pos > DB_IN_MAX ? DB_IN_MAX : mm.n - pos, pr_map_cb, &pm);
            if (rc == DB_ERR_UNAVAILABLE) rc = 0, pos = mm.n;     /* (no karidns_domain_views in this source: every domain is this view's) */
        }
        if (pm.has) pr_map_end(&pm);
        free(mm.ids);
        mm.ids = NULL;
        if (pm.oom) {
            x->oom = true;
            status = EXIT_ERROR;
            free(pm.ex);
            goto fail;
        }
        if (rc != 0) {
            status = db_err(x, rc, "reading karidns_domain_views");
            free(pm.ex);
            goto fail;
        }
        excl = pm.ex;
        nexcl = pm.n;
        if (nexcl > 1) qsort(excl, nexcl, sizeof(int64_t), cmp_i64);
    }
    mm.excl = excl;
    mm.nexcl = nexcl;
    rc = x->drv->scan_catalog_members(x->conn, zi->name, pr_mem_cb, &mm);
    free(excl);
    if (mm.oom) {
        x->oom = true;
        status = EXIT_ERROR;
        goto fail;
    }
    if (rc != 0 && rc != DB_STOPPED) {
        status = db_err(x, rc, "reading the members of a catalog producer");
        goto fail;
    }
    char why[300];
    why[0] = '\0';
    int fr = members_only ? pdns_catalog_members_done(cat) : pdns_catalog_finish(cat, why, sizeof(why));
    if (fr == -1) {
        x->oom = true;
        status = EXIT_ERROR;
        goto fail;
    }
    if (fr == -2) {                                              /* (no SOA: the zone is refused, its members are served) */
        lp->err = strdup(why);
        if (!lp->err) {
            x->oom = true;
            status = EXIT_ERROR;
        }
        goto fail;
    }
    lp->cat = cat;
    lgd(1, "catalog producer '%.200s' (domains.id %lld): %s read, %zu member(s), %lld ms", zi->name, (long long)zi->id, members_only ? "the members" : "the rows and the members", pdns_catalog_n_members(cat),
        (long long)(dns_mono_ms() - t_start));              /* (debug level 1: how often a big catalog is read, and what it costs) */
    if (x->fetch || x->io) pc_note_members(x_vname(x), zi->id, zi->canon ? zi->canon : pcanon, cat);
    return 0;
fail:
    pdns_catalog_free(cat);
    return status;
}

/* a read of the catalog in a snapshot of its own when the caller has none open (the store protocol's drain and pages read outside one) */
static int snap_enter(ctx_t *x, bool *own) {
    *own = !x->snap_open;
    if (!*own) return 0;
    const int rc = x->drv->begin_snapshot(x->conn);
    if (rc != 0) return db_err(x, rc, "snapshot");
    x->snap_open = true;
    return 0;
}
static void snap_leave(ctx_t *x, bool own) {
    if (!own) return;
    x->drv->end_snapshot(x->conn);
    x->snap_open = false;
}

static int producer_read(ctx_t *x, const zinfo_t *zi, bool members_only, lprod_t *lp) {
    bool own;
    int st = snap_enter(x, &own);
    if (st != 0) {
        lp->id = zi->id;
        lp->cat = NULL;
        lp->err = NULL;
        return st;
    }
    st = producer_read_in(x, zi, members_only, lp);
    snap_leave(x, own);
    return st;
}

/* the serial of the catalog `z` as its body will have it (an entry without stamps carries it: a plain schema, a lookup of such a source).  *serial is left as it is when the catalog cannot be made.  0, or an EXIT_* status */
static int producer_entry_serial(ctx_t *x, const zinfo_t *z, uint32_t *serial) {
    lprod_t lp;
    int st = producer_read(x, z, false, &lp);
    if (st != 0) return st;
    if (lp.cat) {
        bool changed;
        producer_serial(x, z, lp.cat, serial, &changed);
    }
    pdns_catalog_free(lp.cat);
    free(lp.err);
    return 0;
}

/* the member part of the stamp of the producer `id` (named `name` in the database): 64 bits of the digest of what its members are; 0 when it cannot be made.  0, or an EXIT_* status */
static int producer_stamp(ctx_t *x, int64_t id, const char *name, uint64_t *stamp) {
    zinfo_t z;
    memset(&z, 0, sizeof(z));
    z.id = id;
    z.name = (char *)name;
    lprod_t lp;
    *stamp = 0;
    int st = producer_read(x, &z, true, &lp);
    if (st != 0) return st;
    if (lp.cat) {
        *stamp = pdns_catalog_member_stamp(lp.cat);
        pthread_mutex_lock(&g_pc_lock);
        pcent_t *e = pc_get(x_vname(x), id, NULL, false);
        if (e) {
            e->stamp = *stamp;
            e->stamp_ok = true;
        }
        pthread_mutex_unlock(&g_pc_lock);
    }
    pdns_catalog_free(lp.cat);
    free(lp.err);
    return 0;
}

/* the producers of the source (domains.type PRODUCER), read once after the loader started, so that the changes of their members are seen: a start that resumes at the cursor of the change log
 * lists no zone, and the process knows no member of any catalog.  Each is read (its member list and its stamp) and kept.  0, or an EXIT_* status */
typedef struct { struct { int64_t id; char *name; } *v; size_t n, cap; bool oom; } pprim_t;
static int pprim_cb(void *ud, const db_zone_row_t *r) {
    pprim_t *p = ud;
    if (p->n == p->cap) {
        size_t nc = p->cap ? p->cap * 2 : 8;
        void *nv = realloc(p->v, nc * sizeof(*p->v));
        if (!nv) return p->oom = true;
        p->v = nv;
        p->cap = nc;
    }
    p->v[p->n].id = r->id;
    p->v[p->n].name = strdup(r->name);
    if (!p->v[p->n].name) return p->oom = true;
    p->n++;
    return 0;
}
static int producers_prime(ctx_t *x) {
    if (!x->drv->scan_producers) return 0;
    pprim_t p;
    memset(&p, 0, sizeof(p));
    bool own;
    int st = snap_enter(x, &own);
    if (st != 0) return st;
    int rc = x->drv->scan_producers(x->conn, pprim_cb, &p);
    snap_leave(x, own);
    if (p.oom) {
        x->oom = true;
        st = EXIT_ERROR;
    } else if (rc != 0 && rc != DB_STOPPED) {
        st = db_err(x, rc, "reading the catalog producers");
    }
    for (size_t i = 0; st == 0 && i < p.n; i++) {
        uint64_t ms;
        st = producer_stamp(x, p.v[i].id, p.v[i].name, &ms);          /* (it keeps the member ids of the catalog as a side effect) */
    }
    for (size_t i = 0; i < p.n; i++) free(p.v[i].name);
    free(p.v);
    return st;
}

/* the catalogs of the wanted producers of this read, before the conversion (a worker cannot ask the database for them while a scan of its connection is open).  0, or an EXIT_* status */
static int producers_load(ctx_t *x) {
    for (size_t i = 0; i < x->nwl; i++) {
        const zinfo_t *zi = &x->zones[x->wl[i]];
        if (!zinfo_is_producer(zi) || zi->bad || zone_type_reason(zi->type) || zi->summary) continue;
        if (x->nprods == x->cprods) {
            size_t nc = x->cprods ? x->cprods * 2 : 4;
            lprod_t *np = realloc(x->prods, nc * sizeof(*np));
            if (!np) {
                x->oom = true;
                return EXIT_ERROR;
            }
            x->prods = np;
            x->cprods = nc;
        }
        lprod_t *lp = &x->prods[x->nprods++];
        memset(lp, 0, sizeof(*lp));
        int st = producer_read(x, zi, false, lp);
        if (st != 0) return st;
    }
    return 0;
}

/* The producers (of this view, that this process has made) that the changed domains ids[0..n) touch: a changed domain that was a member of the last version, or that names the catalog now
 * (domains.catalog read for the ids).  *out: their domain ids, ascending, malloc'ed.  0, or an EXIT_* status. */
typedef struct { size_t np; char (*names)[DNS_NAME_TEXT_SIZE]; bool *hit; } pa_t;
static int pa_cb(void *ud, int64_t did, const char *catalog) {
    pa_t *p = ud;
    char canon[DNS_NAME_TEXT_SIZE];
    (void)did;
    if (!catalog || !pdns_canonical_zone_name(catalog, canon)) return 0;
    for (size_t q = 0; q < p->np; q++)
        if (strcasecmp(p->names[q], canon) == 0) p->hit[q] = true;
    return 0;
}

/* A catalog of CAT_BIG members or more is made at most once in CAT_REGEN_MS because of changes of its members alone (Q13 of the design: a bulk import of 100,000 members, or a steady
 * stream of changes, gives one catalog every 5 s, not one for each change batch).  A change that comes sooner marks the catalog (pcent_t.deferred) and sets the timer of the auto reload to the
 * time that is left, so that a drain with no change in the log follows and makes it.  A change of the rows of the catalog itself is never deferred (it is a change of the zone's own stamp). */
#ifndef CAT_BIG
#define CAT_BIG 1000
#endif
#ifndef CAT_REGEN_MS
#define CAT_REGEN_MS 5000
#endif

static int producers_affected(ctx_t *x, const int64_t *ids, size_t n, int64_t **out, size_t *nout) {
    *out = NULL;
    *nout = 0;
    if (!x->drv->scan_catalogs_in) return 0;
    const int64_t now = dns_mono_ms();
    /* only an auto batch puts a change off: a reload that was asked for (karictl reload, a reload request, the start) makes the catalog now, and a view without auto reload has no timer that
     * would bring the put off change back (H2) */
    const bool can_defer = x->batch_kind == KDB_BATCH_AUTO;
    pthread_mutex_lock(&g_pc_lock);
    size_t np = 0;
    for (size_t i = 0; i < g_npc; i++) np += strcmp(g_pc[i].vname, x_vname(x)) == 0;
    if (np == 0) {
        pthread_mutex_unlock(&g_pc_lock);
        return 0;
    }
    int64_t *res = malloc(np * sizeof(*res));
    char (*names)[DNS_NAME_TEXT_SIZE] = malloc(np * sizeof(*names));
    int64_t *pid = malloc(np * sizeof(*pid));
    bool *hit = calloc(np, sizeof(*hit));
    if (!res || !names || !pid || !hit) {
        pthread_mutex_unlock(&g_pc_lock);
        free(res);
        free(names);
        free(pid);
        free(hit);
        x->oom = true;
        return EXIT_ERROR;
    }
    size_t k = 0;
    for (size_t i = 0; i < g_npc; i++) {
        if (strcmp(g_pc[i].vname, x_vname(x)) != 0) continue;
        pid[k] = g_pc[i].id;
        snprintf(names[k], sizeof(names[k]), "%s", g_pc[i].name);
        for (size_t j = 0; j < n && !hit[k]; j++)
            if (g_pc[i].nmids && bsearch(&ids[j], g_pc[i].mids, g_pc[i].nmids, sizeof(int64_t), cmp_i64)) hit[k] = true;
        k++;
    }
    pthread_mutex_unlock(&g_pc_lock);
    pa_t u = { np, names, hit };
    int rc = 0;
    if (n > 0) {
        bool own;
        if ((rc = snap_enter(x, &own)) != 0) {
            free(res);
            free(names);
            free(pid);
            free(hit);
            return rc;
        }
        for (size_t pos = 0; pos < n && rc == 0; pos += DB_IN_MAX)
            rc = x->drv->scan_catalogs_in(x->conn, ids + pos, n - pos > DB_IN_MAX ? DB_IN_MAX : n - pos, pa_cb, &u);
        snap_leave(x, own);
    }
    size_t nr = 0;
    int64_t due = 0;
    if (rc == 0) {
        pthread_mutex_lock(&g_pc_lock);
        for (size_t q = 0; q < np; q++) {
            pcent_t *e = pc_get(x_vname(x), pid[q], NULL, false);
            if (e) {
                /* the later of the last version and the last read of the members (H3: a change of the records of members that leaves the content as it was is read as often as it comes otherwise) */
                const int64_t lastms = e->made_ms > e->scanned_ms ? e->made_ms : e->scanned_ms;
                const bool young = lastms != 0 && now - lastms < CAT_REGEN_MS;
                if (hit[q] && e->nmids >= CAT_BIG && young && can_defer) {   /* too soon after the last version: later */
                    e->deferred = true;
                    hit[q] = false;
                    if (lastms + CAT_REGEN_MS > due) due = lastms + CAT_REGEN_MS;
                } else if (!hit[q] && e->deferred && (!young || !can_defer)) {   /* it was put off and its time is here (or a load that is not an auto batch is here) */
                    hit[q] = true;
                } else if (!hit[q] && e->deferred && lastms + CAT_REGEN_MS > due) {
                    due = lastms + CAT_REGEN_MS;
                }
                if (hit[q]) e->deferred = false;
            }
            if (hit[q]) res[nr++] = pid[q];
        }
        pthread_mutex_unlock(&g_pc_lock);
        if (due && x->io && !x->fetch && (size_t)x->vslot < x->io->nvn) {      /* the auto reload comes back when the time is here */
            vstate_t *vs = &x->io->vst[x->vslot];
            if (!vs->flush_at || vs->flush_at > due) vs->flush_at = due;
            if (!vs->pending) vs->pending = 1;
        }
    }
    free(names);
    free(pid);
    free(hit);
    if (rc != 0) {
        free(res);
        return db_err(x, rc, "reading domains.catalog");
    }
    if (nr > 1) qsort(res, nr, sizeof(*res), cmp_i64);
    if (nr == 0) {
        free(res);
        res = NULL;
    }
    *out = res;
    *nout = nr;
    return 0;
}

/* B6b: a zone is converted by a worker (the main thread when loader-threads is 1) into a zres_t, and committed to the
 * stream by the main thread, in zones[] order.  The worker never touches the inventory, the socket or the counters: it
 * reads the zone's own entry of zones[] (the Backend's version of it, copied by plan_diff()) and builds the ZONE_BEGIN /
 * ZONE_IMAGE / ZONE_END messages in memory, so a conversion that fails half way leaves nothing on the stream. */
static void io_pump(struct lio *io);
static void fetch_take_cfg(struct lio *io, const kdb_frame_t *fr, const kdb_msg_t *m);

enum { ZR_UNCHANGED = 1, ZR_SENT, ZR_FAILED, ZR_FATAL };
typedef struct {
    uint8_t kind;
    uint8_t *buf;                     /* ZR_SENT: the messages */
    size_t len, cap;
    bool oom;
    uint32_t serial;                  /* ZR_SENT */
    uint8_t digest[KDB_DIGEST_LEN];
    char profile[256];                /* ZR_SENT: the profile the zone names ("" = none): commit_zone() sends its PROFILE first */
    char *reason;                     /* ZR_FAILED */
} zres_t;

/* the Backend takes KDB_ZF_CATALOG_PRODUCED (it checks the catalog zones made here): a dump has no Backend, its readers are the tests of this version */
static bool catprod_flag(const ctx_t *x);

static void zres_reset(zres_t *r) {
    r->kind = 0;
    r->profile[0] = '\0';
    r->len = 0;
    r->oom = false;
    free(r->reason);
    r->reason = NULL;
}

static void zres_free(zres_t *r) {
    free(r->buf);
    free(r->reason);
    memset(r, 0, sizeof(*r));
}

static int zres_emit(void *ud, const uint8_t *msg, size_t len) {
    zres_t *r = ud;
    if (len > r->cap - r->len) {
        size_t nc = r->cap ? r->cap : 4096;
        while (nc - r->len < len) nc *= 2;
        uint8_t *nb = realloc(r->buf, nc);
        if (!nb) {
            r->oom = true;
            return -1;
        }
        r->buf = nb;
        r->cap = nc;
    }
    memcpy(r->buf + r->len, msg, len);
    r->len += len;
    return 0;
}

static void zres_fail(zres_t *r, const char *reason) {
    r->len = 0;
    r->reason = strdup(reason);
    r->kind = r->reason ? ZR_FAILED : ZR_FATAL;
}

typedef struct wk {
    ctx_t *x;                         /* shared; read only while workers run */
    const db_driver_t *drv;
    db_conn_t *conn;
    const mset_t *bulk_meta;          /* bulk scan: the metadata of every zone; NULL = read them zone by zone into zmeta */
    mset_t zmeta;
    bool grouped;                     /* zmeta / zext hold the rows of a group of zones (scan_*_in), sorted by domain_id, not of one zone */
    eset_t zext;                      /* B8: one-zone reads: the extension rows of the zone */
    size_t wi, wend;                  /* the next position of x->wl to finish, and the end of the task */
    pdns_zone_t *cur;
    bool cur_open;
    zres_t res;                       /* scratch for the zone being converted */
    bool oom, stop;
    bool scan_done;                   /* the bulk scan of the records was ended by rec_cb(): the rows left are those of zones after the task */
    int (*deliver)(struct wk *w, size_t pos, zres_t *r);   /* nonzero: stop */
    void *dud;
    char errtext[240];
    char bad[DB_ERRLEN];              /* why a record of the zone at wi is no value ("" = none): the zone is refused */
} wk_t;

#define WZ(w, pos) (&(w)->x->zones[(w)->x->wl[pos]])

static void wk_free(wk_t *w) {
    if (w->cur_open && w->cur) pdns_zone_free(w->cur);
    w->cur = NULL;
    w->cur_open = false;
    mset_free(&w->zmeta);
    eset_free(&w->zext);
    zres_free(&w->res);
}

static void open_current(wk_t *w, const zinfo_t *zi) {
    if (w->cur_open) return;
    w->cur_open = true;
    w->cur = NULL;
    if (zi->name && !zone_type_reason(zi->type)) w->cur = pdns_zone_new(zi->name, &w->x->opts);
    if (zi->name && !zone_type_reason(zi->type) && !w->cur) w->oom = true;
}

/* ---- karidns_profiles (B7a, design 3.7, 1.4) ----
 * The loader does not interpret a profile: it checks that the text can travel (a PROFILE settings value is printable ASCII,
 * TAB and LF, at most 65,535 bytes) and sends it before the first zone of the batch that names it.  The Backend merges it
 * with the zone's own settings (the zone's statements replace the profile's) and parses the result in restricted mode. */
static int prof_cb(void *ud, const db_profile_row_t *r) {
    ctx_t *x = ud;
    if (x->nprofs >= x->cprofs) {
        size_t nc = x->cprofs ? x->cprofs * 2 : 16;
        struct lprof *np = realloc(x->profs, nc * sizeof(*np));
        if (!np) return x->prof_oom = true;
        x->profs = np;
        x->cprofs = nc;
    }
    struct lprof *p = &x->profs[x->nprofs];
    p->name = strdup(r->name);
    p->text = strdup(r->settings ? r->settings : "");
    p->bad = r->bad;
    if (!p->name || !p->text) {
        free(p->name);
        free(p->text);
        return x->prof_oom = true;
    }
    size_t n = strlen(p->text);
    if (n > PDNS_MAX_SETTINGS) {
        p->bad = "its settings text is longer than 65535 bytes";
    } else {
        for (size_t i = 0; i < n; i++) {
            unsigned char c = (unsigned char)p->text[i];
            if ((c < 0x20 || c > 0x7E) && c != '\t' && c != '\n') {
                p->bad = "its settings text has a character other than printable ASCII, TAB and LF";
                break;
            }
        }
    }
    x->nprofs++;
    return 0;
}

static const struct lprof *lprof_find(const ctx_t *x, const char *name) {
    for (size_t i = 0; i < x->nprofs; i++)
        if (strcmp(x->profs[i].name, name) == 0) return &x->profs[i];
    return NULL;
}

static int send_profile_msg(ctx_t *x, const char *name, const char *text) {
    if (kdb_enc_begin(&x->enc, KDB_T_PROFILE) != 0 || kdb_enc_str(&x->enc, 1, name) != 0 || kdb_enc_str(&x->enc, 2, text) != 0 || kdb_enc_end(&x->enc) != 0)
        return -1;
    return send_enc(x);
}

/* the PROFILE message of a zone about to be sent, unless the batch carried this name with this text already.  The Backend
 * keeps the latest text of a name, so two views that read different databases and use the same profile name each get
 * their own text in front of their zones.  The fetch stream has no batch: the profile goes with every zone (commit_zone()),
 * and nothing is remembered.  0, or -1 (output error, memory). */
static int send_profile_for(ctx_t *x, const char *name) {
    const struct lprof *pf = lprof_find(x, name);
    if (!pf) return 0;
    if (x->fetch) return send_profile_msg(x, name, pf->text);
    size_t len = strlen(pf->text);
    struct psent *ps = NULL;
    for (size_t i = 0; i < x->npsent && !ps; i++)
        if (strcmp(x->psent[i].name, name) == 0) ps = &x->psent[i];
    if (ps && ps->len == len && memcmp(ps->text, pf->text, len) == 0) return 0;      /* (the text itself is compared: no hash that could collide) */
    if (!ps) {
        if (x->npsent >= x->cpsent) {
            size_t nc = x->cpsent ? x->cpsent * 2 : 16;
            struct psent *np = realloc(x->psent, nc * sizeof(*np));
            if (!np) {
                x->oom = true;
                return -1;
            }
            memset(np + x->cpsent, 0, (nc - x->cpsent) * sizeof(*np));
            x->psent = np;
            x->cpsent = nc;
        }
        ps = &x->psent[x->npsent];                   /* (a slot past npsent may still own the text of an earlier batch: it is reused below) */
        snprintf(ps->name, sizeof(ps->name), "%s", name);
    }
    char *copy = malloc(len + 1);
    if (!copy) {
        x->oom = true;
        return -1;
    }
    memcpy(copy, pf->text, len + 1);
    free(ps->text);
    ps->text = copy;
    ps->len = len;
    if (ps == &x->psent[x->npsent]) x->npsent++;
    return send_profile_msg(x, name, pf->text);
}

/* the digest gate of pdns_zone_encode_kdb(): a zone whose converted stream has the digest the Backend already holds
 * (same source id, no pending rejection; copied into the zinfo by plan_diff) is not sent unless the request says force */
typedef struct { const ctx_t *x; const zinfo_t *zi; uint8_t digest[KDB_DIGEST_LEN]; } gate_t;

static int gate_cb(void *ud, uint32_t serial, const uint8_t digest[KDB_DIGEST_LEN]) {
    gate_t *g = ud;
    const zinfo_t *zi = g->zi;
    memcpy(g->digest, digest, KDB_DIGEST_LEN);          /* what ZONE_BEGIN will carry: the pending version of the entry */
    if (!g->x->io || g->x->force || !zi->canon) return 0;
    return zi->g_ok && zi->g_source == zi->id && zi->g_serial == serial && memcmp(zi->g_digest, digest, KDB_DIGEST_LEN) == 0;
}

/* index of the first metadata row with domain_id >= id (rows are sorted by domain_id) */
static size_t meta_lower(const mset_t *m, int64_t id) {
    size_t lo = 0, hi = m->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (m->v[mid].domain_id < id) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

/* ---- B12, --check: what is said about a zone (design 7.2) ----
 * The conversion above is the production one; --check only adds what it says.  The reader's own messages and the zone checks of
 * karicheck (dns_zone_lint.c, the same code as `karicheck zone`) are lines of the check protocol. */

/* the reader prefixes its messages with "zone 'NAME' " or "zone 'NAME': "; the line already says which zone */
static const char *chk_strip_zone(const char *msg) {
    size_t n = strlen(g_chk_zone);
    if (n && strncmp(msg, "zone '", 6) == 0 && strncmp(msg + 6, g_chk_zone, n) == 0 && msg[6 + n] == '\'') {
        const char *p = msg + 7 + n;
        if (*p == ':') p++;
        while (*p == ' ') p++;
        return p;
    }
    return msg;
}

static void chk_sink(void *ud, char level, dns_diag_code_t code, const char *text) {
    (void)ud;
    chk_line_coded(level, code, text);
}

/* the first line of a zone: Z <zone> <id> <kind> <view>... (the views karidns_domain_views names, "*" = no row) */
static void chk_zone_begin(ctx_t *x, const zinfo_t *zi, const char *kind) {
    char canon[DNS_NAME_TEXT_SIZE], esc[4 * DNS_NAME_TEXT_SIZE + 4];
    bool ok = zi->name && pdns_canonical_zone_name(zi->name, canon);
    snprintf(g_chk_zone, sizeof(g_chk_zone), "%s", ok ? canon : (zi->name ? zi->name : ""));
    g_chk_id = zi->id;
    chk_escape(g_chk_zone, strlen(g_chk_zone), esc, sizeof(esc), NULL);
    fprintf(g_chk_out, "Z\t%s\t%lld\t%s", esc, (long long)zi->id, ok ? kind : "invalid");
    size_t lo = 0, hi = x->chk_nmap;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (x->chk_map[mid].did < zi->id) lo = mid + 1;
        else hi = mid;
    }
    unsigned n = 0;
    for (size_t i = lo; i < x->chk_nmap && x->chk_map[i].did == zi->id; i++, n++) {
        if (n >= 40) break;
        char v[4 * 256 + 4];
        chk_escape(x->chk_map[i].view, strlen(x->chk_map[i].view), v, sizeof(v), NULL);
        fprintf(g_chk_out, "\t%s", v);
    }
    if (n == 0) fprintf(g_chk_out, "\t*");
    fputc('\n', g_chk_out);
    if (n >= 40 && lo + 40 < x->chk_nmap && x->chk_map[lo + 40].did == zi->id)
        chk_linef('W', "karidns_domain_views has more than 40 rows for this zone; the rest are not checked");
}

/* after pdns_zone_finish(): the reader's warnings, the checks of `karicheck zone` on the parsed zone, the SOA serial, the settings text */
static void chk_zone_report(ctx_t *x, const zinfo_t *zi, pdns_zone_t *z, const struct lprof *pf) {
    for (size_t i = 0; i < z->n_warnings; i++) chk_line('W', chk_strip_zone(z->warnings[i]));
    if (z->warnings_dropped) chk_linef('W', "%zu more warning(s) were dropped", z->warnings_dropped);
    if (z->failed && !z->cname_beside) return;
    if (z->zkind == KDB_ZK_PRIMARY && z->arena_ready) atomic_fetch_add(&g_chk_records, (uint64_t)z->arena.count);
    if (z->zkind == KDB_ZK_PRIMARY && z->arena_ready) {
        kc_tally_t t = {0};
        t.sink = chk_sink;
        char src[40];
        snprintf(src, sizeof(src), "domains.id %lld", (long long)zi->id);
        zone_lint_ttl(&z->arena, "database", &t);
        zone_lint_pdns_types(&z->arena, z->name, &t);
        zone_lint_in_t in = {0};
        in.domain = z->name;
        in.src = src;
        in.ecs_tags = x->chk_ecs;
        in.ecs_tag_count = x->chk_necs;
        in.loc_tags = x->chk_loc;
        in.loc_tag_count = x->chk_nloc;
        in.chk = x->chk_have_pol ? x->chk_pol : NULL;
        in.chk_names = x->chk_names;
        zone_lint_records(&z->arena, &in, &t);
        if (z->serial == 0)
            chk_linef('W', "the SOA serial is 0; PowerDNS may compute the served serial (SOA-EDIT, auto-serial), but KariDNS uses the stored value as it is, "
                              "so secondaries and NOTIFY see serial 0");
    }
    if (z->settings[0] || pf) {          /* karicheck parses the text with the configuration (keys, acl-ceiling) */
        const char *ptext = pf ? pf->text : "";
        size_t zl = strlen(z->settings), pl = strlen(ptext);
        char *zt = malloc(4 * zl + 8), *pt = malloc(4 * pl + 8);
        char zn[4 * DNS_NAME_TEXT_SIZE + 4], pn[4 * 256 + 4];
        if (zt && pt) {
            chk_escape(g_chk_zone, strlen(g_chk_zone), zn, sizeof(zn), NULL);
            chk_escape(z->settings, zl, zt, 4 * zl + 8, NULL);
            chk_escape(pf ? pf->name : "", pf ? strlen(pf->name) : 0, pn, sizeof(pn), NULL);
            chk_escape(ptext, pl, pt, 4 * pl + 8, NULL);
            fprintf(g_chk_out, "S\t%s\t%lld\t%s\t%s\t%s\n", zn, (long long)zi->id, zt, pn, pt);
        } else {
            chk_linef('E', "out of memory");
        }
        free(zt);
        free(pt);
    }
}

/* What refuses the zone z (its metadata fed): pdns_zone_finish() (the settings, every metadata it refuses, and the rows of a zone with data), cryptokeys without PRESIGNED=1 (a primary), and the profile it
 * names (B7a: in karidns_profiles and fit for the stream, design 3.7, 1.4; *pf, NULL when it names none).  NULL: none; else the reason (z->error or buf).  The body (convert_zone()) and the summary of a fetch
 * (fetch_summary()) refuse the same zones (round 3 loader#2: the summary went out for a zone whose body always fails). */
static const char *zone_refusal(const ctx_t *x, const zinfo_t *zi, pdns_zone_t *z, uint8_t skind, const struct lprof **pf, char *buf, size_t bl) {
    *pf = NULL;
    const int fin = pdns_zone_finish(z);                  /* (the zone is finished whatever the verdict: the checks of --check read it) */
    if (zinfo_is_producer(zi) && (zone_has_keys(x, zi->id) || (z->flags & PDNS_F_PRESIGNED)))      /* 0.8 A10 (Q3): the catalog is made here and has no signatures: a zone that is to be signed is not served as an unsigned one */
        return "a catalog producer cannot be signed: the zone has PRESIGNED metadata or cryptokeys, but its catalog is made from the database without signatures (remove them, or serve a signed catalog zone as a MASTER zone)";
    if (fin != 0) return z->error;
    if (skind == KDB_ZK_PRIMARY && zone_has_keys(x, zi->id) && !(z->flags & PDNS_F_PRESIGNED))
        return "the zone has cryptokeys but no PRESIGNED=1 metadata (online signing is not supported)";      /* design 3.5: PowerDNS would sign the zone online, KariDNS serves pre-signed data only */
    if (!z->profile[0]) return NULL;
    *pf = lprof_find(x, z->profile);
    if (!*pf) {
        snprintf(buf, bl, "the profile '%.64s' (X-KARIDNS-PROFILE) is not defined in karidns_profiles", z->profile);
        return buf;
    }
    if ((*pf)->bad) {
        snprintf(buf, bl, "the profile '%.64s' cannot be used: %s", z->profile, (*pf)->bad);
        return buf;
    }
    return NULL;
}

/* --check: what the catalog of a producer is (the warnings of the members it could not list, the counts) */
static void producer_check_report(const pdns_catalog_t *cat, uint32_t serial) {
    for (size_t i = 0; i < pdns_catalog_n_warnings(cat); i++) chk_line('W', pdns_catalog_warning(cat, i));
    if (pdns_catalog_warnings_dropped(cat)) chk_linef('W', "%zu more warning(s) about the members were dropped", pdns_catalog_warnings_dropped(cat));
    if (pdns_catalog_n_ignored(cat))
        chk_linef('W', "%zu other row(s) of the catalog zone itself are ignored: only its SOA and apex NS records are used, the version and the members are made from the database (as in PowerDNS 5.1)",
                  pdns_catalog_n_ignored(cat));
    chk_linef('I', "catalog producer: %zu member(s) listed, %zu not listed, %zu zone(s) with this catalog excluded for their type, SOA serial %u (RFC 9432)", pdns_catalog_n_members(cat),
              pdns_catalog_n_skipped(cat), pdns_catalog_n_excluded(cat), (unsigned)serial);
}

/* the zone z of a catalog producer: its rows are the catalog (producers_load() read it) with the serial this content gets.  NULL, or why the zone cannot be made */
static const char *producer_fill(const wk_t *w, const zinfo_t *zi, pdns_zone_t *z) {
    ctx_t *x = w->x;
    const lprod_t *lp = producer_find(x, zi->id);
    if (!lp) return "internal error: the catalog producer was not read";
    if (!lp->cat) return lp->err ? lp->err : "the catalog producer could not be read";
    uint32_t serial;
    bool changed;
    producer_serial(x, zi, lp->cat, &serial, &changed);
    if (x->check) {
        producer_check_report(lp->cat, serial);
    } else if (changed) {
        for (size_t i = 0; i < pdns_catalog_n_warnings(lp->cat); i++) lg(LOG_WARNING, "catalog producer '%s' (domains.id %lld): %s", zi->canon ? zi->canon : zi->name, (long long)zi->id, pdns_catalog_warning(lp->cat, i));
        lgd(1, "catalog producer '%s' (domains.id %lld): %zu member(s), serial %u", zi->canon ? zi->canon : zi->name, (long long)zi->id, pdns_catalog_n_members(lp->cat), (unsigned)serial);
    }
    (void)pdns_catalog_fill(lp->cat, z, serial);                    /* (a failure is z->failed: pdns_zone_finish() says why) */
    return NULL;
}

/* Convert the zone zi (its rows were added to w->cur) into w->res.  Never fails: a bad zone is a ZR_FAILED result. */
static void convert_zone(wk_t *w, const zinfo_t *zi) {
    ctx_t *x = w->x;
    zres_t *r = &w->res;
    zres_reset(r);
    open_current(w, zi);
    pdns_zone_t *z = w->cur;
    const char *tr = zone_type_reason(zi->type);
    const uint8_t skind = zone_sec_kind(zi->type);
    if (x->check) chk_zone_begin(x, zi, tr ? "other" : skind == KDB_ZK_SECONDARY ? "secondary" : skind == KDB_ZK_CATALOG ? "catalog" : zinfo_is_producer(zi) ? "producer" : "primary");
    if (z && skind != KDB_ZK_PRIMARY && pdns_zone_set_secondary(z, skind, zi->master) != 0) w->oom = true;
    if (z && skind == KDB_ZK_PRIMARY && zi->summary) {
        pdns_zone_set_summary(z, zi->serial, zi->has_timers, zi->t_refresh, zi->t_retry, zi->t_expire);
        if (zi->apex && zi->has_timers) {
            if (pdns_zone_set_apex(z, zi->apex->data, lapex_rname(zi->apex), zi->apex->minimum, zi->apex->soa_ttl, zi->apex->ns_ttl, lapex_ns(zi->apex),
                                   lapex_glue(zi->apex), zi->apex->glue_len) != 0 ||
                pdns_zone_set_notify_addrs(z, lapex_naddr(zi->apex), zi->apex->naddr_len) != 0)
                w->oom = true;
        }
    }
    if (w->oom) {
        r->kind = ZR_FATAL;
    } else if (zi->bad || w->bad[0]) {              /* (the zone alone is refused; its rows in the tables that are read for all zones together, bad rows) */
        zres_fail(r, zi->bad ? zi->bad : w->bad);
    } else if (!zi->name) {
        zres_fail(r, "domains.name is NULL");
    } else if (tr) {
        zres_fail(r, tr);
    } else {
        const char *rowbad = NULL;
        /* metadata of this zone (sorted by domain_id) */
        const mset_t *m = w->bulk_meta ? w->bulk_meta : &w->zmeta;
        for (size_t mi = (w->bulk_meta || w->grouped) ? meta_lower(m, zi->id) : 0; !z->failed && mi < m->n && m->v[mi].domain_id == zi->id; mi++) {
            if (m->v[mi].bad) {
                rowbad = m->v[mi].content;
                break;
            }
            db_meta_row_t row = { zi->id, m->v[mi].kind, m->v[mi].content, NULL };
            pdns_zone_add_meta(z, &row);
        }
        if (!rowbad && skind == KDB_ZK_PRIMARY && !zi->summary && x->has_ext) rowbad = eset_feed(w->bulk_meta ? &x->ext : &w->zext, zi->id, z);      // B8: tags, tinydns attributes, tag definitions
        if (!rowbad && !z->failed && zinfo_is_producer(zi)) rowbad = producer_fill(w, zi, z);                                                           // 0.8 A10: the catalog
        const struct lprof *pf = NULL;
        char pwhy[200];
        const char *why = rowbad ? rowbad : zone_refusal(x, zi, z, skind, &pf, pwhy, sizeof(pwhy));
        if (!x->check)
            for (size_t i = 0; i < z->n_warnings; i++)
                lg(LOG_WARNING, "warning: %s", z->warnings[i]);
        if (x->check && !rowbad) chk_zone_report(x, zi, z, pf && !pf->bad ? pf : NULL);        // B12: warnings, the zone checks of karicheck, the settings text
        if (x->check && why == z->error && z->cname_beside && z->arena_ready) {
            r->kind = ZR_UNCHANGED;     /* (0.8: the checks have said it, with their code and for every owner) */
        } else if (why) {
            zres_fail(r, why);
        } else {
            gate_t g;
            memset(&g, 0, sizeof(g));
            g.x = x;
            g.zi = zi;
            pdns_kdb_params_t p = { x->view, zi->id, KDB_ZK_PRIMARY, NULL, gate_cb, &g, pf ? pf->text : NULL, x->fetch ? zreq(x, zi) : 0,
                                    (zi->sigwait ? KDB_ZF_SIGNER_WAIT : 0u) | (zinfo_is_producer(zi) && !x->check && catprod_flag(x) ? KDB_ZF_CATALOG_PRODUCED : 0u) };
            char msg[PDNS_ERR_LEN + 100];
            int er = pdns_zone_encode_kdb(z, &p, zres_emit, r, msg, sizeof(msg));
            if (er == 0) {
                r->kind = ZR_SENT;
                r->serial = z->serial;
                /* design 3.2: serial 0 is loaded as it is, with a warning.  Here, not before the digest gate: a zone the Backend already
                 * has (ZR_UNCHANGED) is not said again on every reload, only a new version of it */
                if (!x->check && skind == KDB_ZK_PRIMARY && z->serial == 0)
                    lg(LOG_WARNING, "zone '%s' (domains.id %lld): the SOA serial is 0; PowerDNS may compute the served serial (SOA-EDIT, auto-serial), "
                                    "but KariDNS uses the stored value as it is, so secondaries and NOTIFY see serial 0", z->name, (long long)zi->id);
                snprintf(r->profile, sizeof(r->profile), "%s", z->profile);
                memcpy(r->digest, g.digest, KDB_DIGEST_LEN);
            } else if (er == 1) {
                r->kind = ZR_UNCHANGED;     /* converted, but the Backend has exactly this version */
            } else if (r->oom) {
                r->kind = ZR_FATAL;
            } else {
                zres_fail(r, msg);
            }
        }
    }
    pdns_zone_free(z);
    w->cur = NULL;
    w->cur_open = false;
    w->bad[0] = '\0';
}

static int send_simple_header(ctx_t *x);

/* Write the result of one zone to the stream (the main thread only; this is where the counters and the inventory are
 * touched).  0, or -1 on a fatal error (output, memory). */
static void lg_refused_forget(const char *view, const char *zone);
static int commit_zone(ctx_t *x, const zinfo_t *zi, zres_t *r) {
    if (r->kind == ZR_FATAL) {
        x->oom = true;
        return -1;
    }
#ifdef KARIDNS_TEST_EVICT
    if (x->fetch) test_pause("KARIDNS_TEST_FETCH_HOLD");
#endif
    if (send_simple_header(x) != 0) {
        x->io_error = true;
        return -1;
    }
    x->n_read++;
    switch (r->kind) {
    case ZR_UNCHANGED:
        x->n_unchanged++;
        if (atomic_load_explicit(&g_debug, memory_order_relaxed) >= 2) {
            char shown[210];
            clean_reason(zi->name ? zi->name : "(NULL)", shown, sizeof(shown));
            lgd(2, "zone '%s' (domains.id %lld): not sent, the Backend has this version (same digest)", shown, (long long)zi->id);
        }
        return 0;
    case ZR_FAILED: {
        const uint32_t unwritten = x->n_unwritten;
        int rc = send_failed(x, zi, r->reason);
        if (rc == 0 && x->n_unwritten == unwritten && x->fb && zi->bidx) x->fb->done[zi->bidx - 1] = true;      /* (the ZONE_FAILED is the answer of that request of a batch) */
        return rc;
    }
    default:                                   /* ZR_SENT */
        fw_lock(x);                            /* (D1a: the profile and the zone go out together) */
        /* The fetch stream is written by every worker of the pool, and the Backend keeps the latest text of a profile name from any of them (views that read different
         * databases may use the same name with other texts): the profile goes out with each zone, under the same lock, never "already sent" by an earlier zone of a batch,
         * whose text another worker's zone may have replaced since (send_profile_for() keeps no record on the fetch stream) */
        if ((r->profile[0] && send_profile_for(x, r->profile) != 0) || emit_file(x, r->buf, r->len) != 0) {       /* B7a: the profile text comes first */
            fw_unlock(x);
            return -1;
        }
        fw_unlock(x);
        x->n_zones++;
        if (x->fetch && !zi->summary && zi->canon) lg_refused_forget(x->ref_vname, zi->canon);
        if (x->fb && zi->bidx) x->fb->done[zi->bidx - 1] = true;      /* (the zone is the answer of that request of a batch) */
        if (atomic_load_explicit(&g_debug, memory_order_relaxed) >= 2) {      /* 0.7 M3: what went to the Backend */
            char shown[210];
            clean_reason(zi->name ? zi->name : "(NULL)", shown, sizeof(shown));
            lgd(2, "zone '%s' (domains.id %lld): sent, serial %u, %zu octets%s%s", shown, (long long)zi->id, (unsigned)r->serial, r->len,
                zi->summary ? ", summary" : "", x->fetch ? ", for a fetch" : "");
        }
        if (x->fetch && x->fetch_vname && !zi->summary) fev_push(x->fetch_vname, zi->canon, zi->id, r->serial, r->digest, x->fetch_change_seq);     /* (a fetch has no inventory of its own: the main thread keeps it; the summary of a fetch is no data in memory) */
        if (x->io && !x->fetch) {              /* sent: what the Backend will have once it says "applied" */
            inv_ent_t *ie = inv_get(&x->io->inv, x->vslot, zi->canon);
            if (!ie) {
                x->oom = true;
                return -1;
            }
            ie->has_pend = true;
            ie->dirty = false;                   /* (set again by the answer, or by a fetch that is served until then) */
            ie->p_changed = zi->changed;
            if (zi->changed) ie->changed_at = atomic_fetch_add(&g_change_seq, 1) + 1;
            ie->p_resident = !zi->summary;
            ie->p_source_id = zi->id;
            ie->p_serial = r->serial;
            memcpy(ie->p_digest, r->digest, KDB_DIGEST_LEN);
        }
        return 0;
    }
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the scan                                                                                                       */
/* ------------------------------------------------------------------------------------------------------------- */

/* convert and hand over the zone at w->wi; nonzero when the load must stop */
static int finish_pos(wk_t *w) {
    if (g_stop || (w->x->fetch && atomic_load_explicit(&g_fetch_stop, memory_order_relaxed))) {      /* B13: SIGTERM / SIGINT: stop reading and converting at the next zone (the main thread sees g_stop and ends the load); D1a: the fetch thread is told to end */
        w->stop = true;
        return 1;
    }
    size_t pos = w->wi++;
    convert_zone(w, WZ(w, pos));
    if (w->deliver(w, pos, &w->res) != 0) {
        w->stop = true;
        return 1;
    }
    return 0;
}

static int rec_cb(void *ud, int64_t did, const db_record_row_t *row) {
    wk_t *w = ud;
    if (g_stop) {                                      /* B13: also inside a long scan, which converts nothing for the rows of unwanted zones */
        w->stop = true;
        return 1;
    }
    while (w->wi < w->wend && WZ(w, w->wi)->id < did) {
        if (finish_pos(w) != 0) return 1;
    }
    if (w->wi >= w->wend) {            /* every zone of the task is done, and the rows come in domain_id order: nothing wanted follows */
        if (w->grouped) return 0;
        w->scan_done = true;
        return 1;
    }
    if (WZ(w, w->wi)->id != did) return 0;                          /* a row of a domain that is not wanted: ignored */
    open_current(w, WZ(w, w->wi));
    if (w->oom) {
        w->stop = true;
        return 1;
    }
    if (row->bad) {
        if (!w->bad[0] && !zinfo_no_rows(WZ(w, w->wi))) snprintf(w->bad, sizeof(w->bad), "%s", row->bad);
        return 0;
    }
    if (w->cur && !w->cur->failed && !zinfo_no_rows(WZ(w, w->wi))) pdns_zone_add_record(w->cur, row);   /* B7b: a SLAVE's rows are PowerDNS's copy of the transfer */
    return 0;
}

static int send_hello(ctx_t *x, const char *driver_list, uint32_t pid);
static int db_err_c(const db_driver_t *drv, db_conn_t *conn, char *errtext, size_t cap, int rc, const char *what);
static int read_err(ctx_t *x, db_conn_t *conn, char *errtext, size_t cap, int rc, const char *what);

enum { TK_FATAL = -1, TK_AGAIN = -2 };      /* a task returns 0, an EXIT_* status of a database error, TK_FATAL, or (the pool only) TK_AGAIN: read the source again */

/* The extension rows of a group of zones (scan_ext_in) into e. */
static int eset_load_in(const db_driver_t *drv, db_conn_t *conn, const int64_t *ids, size_t n, eset_t *e) {
    db_ext_sink_t sink = { eset_tags_cb, eset_td_cb, eset_def_cb, e };
    return drv->scan_ext_in(conn, ids, n, &sink);
}

/* Several zones at a time (drivers with scan_*_in): per group of up to DB_IN_MAX consecutive wanted zones one statement for the
 * metadata, one set for the extension tables and one for the records, instead of fifteen round trips for every zone.  The metadata and
 * the extension rows of the group are held (a few rows per zone); the records are streamed as in the bulk scan, so a group costs no more
 * memory than one zone.  The zones are converted and handed over in the same order as one by one, so the stream is the same bytes. */
static int run_group(wk_t *w, size_t a, size_t b) {
    const db_driver_t *drv = w->drv;
    for (size_t pos = a; pos < b;) {
        size_t e = b - pos > DB_IN_MAX ? pos + DB_IN_MAX : b;
        int64_t ids[DB_IN_MAX], rids[DB_IN_MAX];
        size_t nr = 0;
        for (size_t i = pos; i < e; i++) {
            ids[i - pos] = WZ(w, i)->id;
            if (!zinfo_no_rows(WZ(w, i))) rids[nr++] = WZ(w, i)->id;       /* B7b: no records for a secondary zone */
        }
        mset_reset(&w->zmeta);
        eset_reset(&w->zext);
        w->grouped = true;
        w->wi = pos;
        w->wend = e;
        if (w->x->fetch) fr_note(w->x->fetch_bg, e - pos);
        int rc = drv->scan_metadata_in(w->conn, ids, e - pos, meta_cb, &w->zmeta);
        if (rc == 0 && nr && w->x->has_ext) rc = eset_load_in(drv, w->conn, rids, nr, &w->zext);
        if (rc == 0 && nr) rc = drv->scan_records_in(w->conn, rids, nr, rec_cb, w);
        if (rc != 0) {
            w->grouped = false;
            if (rc == DB_STOPPED) {
                if (w->zmeta.oom || w->zext.oom) w->oom = true;
                return TK_FATAL;
            }
            return read_err(w->x, w->conn, w->errtext, sizeof(w->errtext), rc, "reading the zone");
        }
        while (w->wi < w->wend)
            if (finish_pos(w) != 0) {
                w->grouped = false;
                return TK_FATAL;
            }
        w->grouped = false;
        pos = e;
    }
    return 0;
}

/* Read and convert the wanted zones at positions a..b-1 of x->wl.  bulk: one scan of the records (all = the whole table,
 * otherwise the domain_id range of the zones), else one query per zone. */
static int run_task(wk_t *w, size_t a, size_t b, bool bulk, bool all) {
    const db_driver_t *drv = w->drv;
    int rc;
    w->wi = a;
    w->wend = b;
    w->scan_done = false;
    if (bulk) {
        bool rows = false;                                  /* D1a milestone 4: a task of summaries only reads no records (the metadata are in x->meta) */
        for (size_t pos = a; pos < b && !rows; pos++) rows = !zinfo_no_rows(WZ(w, pos));
        if (!rows) rc = 0;
        else if (all) rc = drv->scan_records(w->conn, NULL, rec_cb, w);
        else rc = drv->scan_records_range(w->conn, WZ(w, a)->id, WZ(w, b - 1)->id, rec_cb, w);
        if (rc == DB_STOPPED && w->scan_done) rc = 0;       /* the scan was ended on purpose (rec_cb(): the window is full) */
        if (rc != 0 && rc != DB_STOPPED) return db_err_c(drv, w->conn, w->errtext, sizeof(w->errtext), rc, "reading records");
        if (rc == DB_STOPPED) {
            if (!w->stop) {
                lg(LOG_ERR, "internal error: the scan was stopped");
                snprintf(w->errtext, sizeof(w->errtext), "internal error: the scan was stopped");
                return EXIT_ERROR;
            }
            return TK_FATAL;
        }
        while (w->wi < w->wend)
            if (finish_pos(w) != 0) return TK_FATAL;
        return 0;
    }
    if (b - a > 1 && drv->scan_records_in && drv->scan_metadata_in && (!w->x->has_ext || drv->scan_ext_in)) return run_group(w, a, b);
    for (size_t pos = a; pos < b; pos++) {
        int64_t id = WZ(w, pos)->id;
        w->wi = pos;
        if (w->x->fetch) fr_note(w->x->fetch_bg, 1);
        mset_reset(&w->zmeta);
        bool sec = zinfo_no_rows(WZ(w, pos));     /* B7b: no records are read for a secondary zone */
        eset_reset(&w->zext);
        if ((rc = drv->scan_metadata(w->conn, &id, meta_cb, &w->zmeta)) != 0 || (!sec && (rc = drv->scan_records(w->conn, &id, rec_cb, w)) != 0) ||
            (!sec && w->x->has_ext && (rc = eset_load(drv, w->conn, &id, &w->zext)) != 0)) {
            if (rc == DB_STOPPED) {
                if (w->zmeta.oom || w->zext.oom) w->oom = true;
                return TK_FATAL;
            }
            return read_err(w->x, w->conn, w->errtext, sizeof(w->errtext), rc, "reading the zone");
        }
        if (finish_pos(w) != 0) return TK_FATAL;
    }
    return 0;
}

/* loader-threads 1 (or a single zone): the main thread converts and commits, zone by zone, on the connection of the view */
static int deliver_inline(wk_t *w, size_t pos, zres_t *r) {
    return commit_zone(w->x, WZ(w, pos), r);
}

/* --check: nothing is sent; the zones the production load would refuse are the errors (the converted stream is discarded) */
static int deliver_check(wk_t *w, size_t pos, zres_t *r) {
    ctx_t *x = w->x;
    (void)pos;
    x->chk_zones++;
    if (r->kind == ZR_FATAL) {
        x->oom = true;
        return -1;
    }
    if (r->kind == ZR_FAILED) chk_line('E', chk_strip_zone(r->reason));
    return 0;
}

/* ---- loader-threads N > 1 (design 1.5, D10) ----
 * N workers, each with its own connection and snapshot (later than the main thread's, so the change seq in BATCH_BEGIN
 * never runs ahead of what they read), take tasks of consecutive wanted zones from an atomic counter and convert them.
 * The results go through a window of slots indexed by the zone's position in x->wl; the main thread commits the slots in
 * position order, so the stream is the same as with one thread.  No mutex: the hand-over is the slot state (release /
 * acquire), the window base `emitted`, and a byte budget for results that wait out of order.  Waiting is by sched_yield
 * and short sleeps (the main thread also polls the socket, so the Backend's answers are read while it waits). */
#define POOL_BUDGET (256u << 20)         /* bytes of finished zones waiting for their turn (the next one in line is always taken) */
#define POOL_MAX 16
#define POOL_SNAPSHOT_TRIES 3            /* readings of a source whose change log moved while the workers started (run_view()); the last one reads on */

static unsigned g_pool_again;            /* the sources read again so far (tests look at it) */
#ifdef KARIDNS_UNIT_TEST
static void (*g_pool_hook)(void);        /* a test: called once, after the main thread's snapshot and before the workers start */
#endif

typedef struct { _Atomic int state; zres_t r; } zslot_t;       /* 0 empty, 1 full */

typedef struct pool {
    ctx_t *x;
    const db_source_t *src;
    bool bulk;
    size_t n_want, chunk, win;
    zslot_t *slots;
    _Atomic size_t next_task, emitted, buffered;
    _Atomic bool stop;
    _Atomic int failed;                  /* the first EXIT_* status of a worker, 0 = none */
    _Atomic bool oom;
    /* the check of the change log position (ctx_t.pos_valid): every worker reads the position of its snapshot and waits for the verdict of the main thread
     * before it reads a zone, so that nothing has been sent when the source is read again */
    bool check;
    uint64_t pos_m;
    _Atomic size_t checked;
    _Atomic bool moved;
    _Atomic int verdict;                 /* 0 waiting, 1 read the zones, 2 leave (the source is read again) */
    wk_t wk[POOL_MAX];
    char errtext[240];                   /* of the first failing worker (written once, under the CAS on `failed`) */
    pthread_t tid[POOL_MAX];
} pool_t;

static void nap(unsigned *spins) {
    if (++*spins < 32) {
        sched_yield();
    } else {
        struct timespec ts = { 0, 200000 };
        nanosleep(&ts, NULL);
    }
}

static void pool_fail(pool_t *p, wk_t *w, int status) {
    int none = 0;
    if (atomic_compare_exchange_strong(&p->failed, &none, status)) snprintf(p->errtext, sizeof(p->errtext), "%s", w->errtext);
    atomic_store(&p->stop, true);
}

static int deliver_slot(wk_t *w, size_t pos, zres_t *r) {
    pool_t *p = w->dud;
    unsigned spins = 0;
    for (;;) {                                                         /* the slot of pos is free once pos - win is committed */
        if (atomic_load_explicit(&p->stop, memory_order_acquire)) return -1;
        if (pos < atomic_load_explicit(&p->emitted, memory_order_acquire) + p->win) break;
        nap(&spins);
    }
    spins = 0;
    while (pos != atomic_load_explicit(&p->emitted, memory_order_acquire) &&
           atomic_load_explicit(&p->buffered, memory_order_relaxed) + r->len > POOL_BUDGET) {
        if (atomic_load_explicit(&p->stop, memory_order_acquire)) return -1;
        nap(&spins);
    }
    zslot_t *s = &p->slots[pos % p->win];
    zres_t t = s->r;                                                   /* swap, so both sides keep their buffers */
    s->r = *r;
    *r = t;
    atomic_fetch_add_explicit(&p->buffered, s->r.len, memory_order_relaxed);
    atomic_store_explicit(&s->state, 1, memory_order_release);
    return 0;
}

static void *worker_main(void *arg) {
    wk_t *w = arg;
    pool_t *p = w->dud;
    char err[DB_ERRLEN];
    int rc = w->drv->open(&w->conn, p->src, err, sizeof(err));
    if (rc != 0) {
        lg(LOG_ERR, "%s", err);
        clean_reason(err, w->errtext, sizeof(w->errtext));
        pool_fail(p, w, rc == DB_ERR_RETRY ? EXIT_RETRY : EXIT_ERROR);
        return NULL;
    }
    /* B11b: the driver learns which optional tables the source has (has_ext, ...) from check_schema(), as in run_view(); a worker
     * that skipped it read the zones one by one (bulk off) with scan_ext() failing "the ... tables do not exist" on a database that
     * has them, so a reload of two or more zones with loader-threads > 1 failed as a whole */
    db_schema_info_t si;
    memset(&si, 0, sizeof(si));
    if ((rc = w->drv->check_schema(w->conn, &si)) != 0) {
        pool_fail(p, w, db_err_c(w->drv, w->conn, w->errtext, sizeof(w->errtext), rc, "schema"));
        w->drv->close(w->conn);
        w->conn = NULL;
        return NULL;
    }
    if ((rc = w->drv->begin_snapshot(w->conn)) != 0) {
        pool_fail(p, w, db_err_c(w->drv, w->conn, w->errtext, sizeof(w->errtext), rc, "snapshot"));
        w->drv->close(w->conn);
        w->conn = NULL;
        return NULL;
    }
    bool read_zones = true;
    if (p->check) {
        /* the position of the change log in this snapshot, against the main thread's: a commit between the two snapshots (the zone list, the metadata and the
         * keys are the main thread's, the rows are ours) makes a zone a mix of two commits.  The main thread decides once every worker has looked. */
        uint64_t wpos = 0;
        if (w->drv->changes_max(w->conn, &wpos) == 0 && wpos != p->pos_m) atomic_store(&p->moved, true);
        atomic_fetch_add(&p->checked, 1);
        unsigned spins = 0;
        while (atomic_load_explicit(&p->verdict, memory_order_acquire) == 0 && !atomic_load_explicit(&p->stop, memory_order_acquire)) nap(&spins);
        read_zones = atomic_load_explicit(&p->verdict, memory_order_acquire) == 1;
    }
    while (read_zones && !atomic_load_explicit(&p->stop, memory_order_acquire)) {
        size_t t = atomic_fetch_add_explicit(&p->next_task, 1, memory_order_relaxed);
        size_t a = t * p->chunk;
        if (a >= p->n_want) break;
        size_t b = a + p->chunk < p->n_want ? a + p->chunk : p->n_want;
        int st = run_task(w, a, b, p->bulk, false);
        if (st == 0) continue;
        if (st == TK_FATAL) {
            if (w->oom) {
                atomic_store(&p->oom, true);
                snprintf(w->errtext, sizeof(w->errtext), "out of memory");
                pool_fail(p, w, EXIT_ERROR);
            }
            atomic_store(&p->stop, true);                              /* otherwise the main thread asked us to stop */
        } else {
            pool_fail(p, w, st);
        }
        break;
    }
    w->drv->end_snapshot(w->conn);
    w->drv->close(w->conn);
    w->conn = NULL;
    return NULL;
}

/* Wait for the next result while reading what the Backend sent.  0, or -1 when the load must stop. */
static int pool_wait(ctx_t *x, unsigned *spins) {
    if (g_stop) return -1;
    if (x->io) {
        struct pollfd pf = { x->io->fd, POLLIN, 0 };
        if (*spins > 32) {
            int r = poll(&pf, 1, 1);
            if (r > 0) io_pump(x->io);
        } else {
            nap(spins);
        }
        if (x->io->eof || x->io->failed) {
            errno = EPIPE;
            x->io_error = true;
            return -1;
        }
        ++*spins;
        return 0;
    }
    nap(spins);
    return 0;
}

static int run_pool(ctx_t *x, const db_source_t *src, bool bulk, size_t n_want, size_t nthr) {
    pool_t *p = calloc(1, sizeof(*p));
    if (!p) {
        x->oom = true;
        return TK_FATAL;
    }
    p->x = x;
    p->src = src;
    p->bulk = bulk;
    p->n_want = n_want;
    size_t cmax = bulk ? 128 : (x->drv->scan_records_in ? 64 : 32);
    p->chunk = n_want / (nthr * 4);
    if (p->chunk < 1) p->chunk = 1;
    if (p->chunk > cmax) p->chunk = cmax;
    p->win = nthr * p->chunk * 3 + 8;
    p->check = x->pos_valid;
    p->pos_m = x->pos_m;
    atomic_store(&p->verdict, p->check ? 0 : 1);
    p->slots = calloc(p->win, sizeof(*p->slots));
    if (!p->slots) {
        free(p);
        x->oom = true;
        return TK_FATAL;
    }
#ifdef KARIDNS_UNIT_TEST
    if (g_pool_hook) {                                                 /* a test commits a change here: after the main thread's snapshot, before the workers' */
        void (*h)(void) = g_pool_hook;
        g_pool_hook = NULL;
        h();
    }
#endif
    sigset_t all, old;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, &old);                            /* workers take no signals: SIGTERM is for the main thread */
    size_t started = 0;
    int rc_create = 0;
    for (size_t i = 0; i < nthr; i++) {
        wk_t *w = &p->wk[i];
        w->x = x;
        w->drv = x->drv;
        w->bulk_meta = bulk ? &x->meta : NULL;
        w->deliver = deliver_slot;
        w->dud = p;
        rc_create = pthread_create(&p->tid[i], NULL, worker_main, w);       /* (returns the error; errno is not set) */
        if (rc_create != 0) break;
        dns_thread_set_namef(p->tid[i], "kd-ldwork", (unsigned)i);
        started++;
    }
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    int result = 0;
    bool again = false, commit_failed = false;
    if (started == 0) {
        lg(LOG_ERR, "cannot start the loader threads: %s", strerror(rc_create));
        snprintf(x->errtext, sizeof(x->errtext), "cannot start the loader threads");
        result = EXIT_ERROR;
        atomic_store(&p->stop, true);
    }
    if (started && p->check) {
        unsigned bspins = 0;
        while (atomic_load_explicit(&p->checked, memory_order_acquire) < started) {
            if (atomic_load_explicit(&p->failed, memory_order_acquire) || pool_wait(x, &bspins) != 0) goto drain;
        }
        if (atomic_load(&p->moved)) {
            again = x->pool_retry_ok;
            if (again) g_pool_again++;
            else lg(LOG_WARNING, "the database changed while the loader threads started their snapshots, again and again; reading on: a zone can be a mix "
                                 "of two commits until the next reload reads it");
        }
        atomic_store_explicit(&p->verdict, again ? 2 : 1, memory_order_release);
        if (again) goto drain;
    }
    for (size_t pos = 0; started && pos < n_want; pos++) {
        zslot_t *s = &p->slots[pos % p->win];
        unsigned spins = 0;
        while (atomic_load_explicit(&s->state, memory_order_acquire) != 1) {
            if (atomic_load_explicit(&p->failed, memory_order_acquire) || pool_wait(x, &spins) != 0) goto drain;
        }
        int rc = commit_zone(x, &x->zones[x->wl[pos]], &s->r);
        atomic_fetch_sub_explicit(&p->buffered, s->r.len, memory_order_relaxed);
        s->r.len = 0;
        atomic_store_explicit(&s->state, 0, memory_order_relaxed);
        atomic_store_explicit(&p->emitted, pos + 1, memory_order_release);
        if (rc != 0) {
            commit_failed = true;                                  /* (an encoder error leaves neither io_error nor oom: fatal as with one thread, finish_pos()) */
            goto drain;
        }
    }
drain:
    atomic_store(&p->stop, true);
    for (size_t i = 0; i < started; i++) pthread_join(p->tid[i], NULL);
    if (x->io_error || x->oom || commit_failed) {
        result = TK_FATAL;
    } else if (g_stop) {
        result = TK_FATAL;
    } else if (atomic_load(&p->failed)) {
        if (atomic_load(&p->oom)) x->oom = true;
        result = atomic_load(&p->failed);
        snprintf(x->errtext, sizeof(x->errtext), "%s", p->errtext);
        if (x->oom) result = TK_FATAL;
    } else if (again) {
        result = TK_AGAIN;
    }
    for (size_t i = 0; i < nthr; i++) wk_free(&p->wk[i]);
    for (size_t i = 0; i < p->win; i++) zres_free(&p->slots[i].r);
    free(p->slots);
    free(p);
    return result;
}

/* Convert the n_want wanted zones.  Returns 0, an EXIT_* status of a database error (x->errtext says what), or TK_FATAL. */
static int run_zones(ctx_t *x, const db_source_t *src, bool bulk, size_t n_want) {
    size_t nthr = x->nthreads < n_want ? x->nthreads : n_want;
    if (nthr > POOL_MAX) nthr = POOL_MAX;
    if (nthr > 1) return run_pool(x, src, bulk, n_want, nthr);
    wk_t w;
    memset(&w, 0, sizeof(w));
    w.x = x;
    w.drv = x->drv;
    w.conn = x->conn;
    w.bulk_meta = bulk ? &x->meta : NULL;
    w.deliver = x->check ? deliver_check : deliver_inline;
    int st = run_task(&w, 0, n_want, bulk, true);
    if (w.oom) x->oom = true;
    if (st > 0) snprintf(x->errtext, sizeof(x->errtext), "%s", w.errtext);
    wk_free(&w);
    return st;
}

static int send_hello(ctx_t *x, const char *driver_list, uint32_t pid) {
    if (kdb_enc_begin(&x->enc, KDB_T_HELLO) != 0 || kdb_enc_u16(&x->enc, 1, KDB_VERSION) != 0 ||
        kdb_enc_str(&x->enc, 2, KARIDNS_VERSION) != 0 || kdb_enc_str(&x->enc, 3, driver_list) != 0 ||
        kdb_enc_u32(&x->enc, 4, pid) != 0 ||
        /* 0.7 M3: every zone of the database travels as a zone image, in the image version of this build: the Backend takes no other loader (KDB_FEAT_IMAGE, tag 6) */
        kdb_enc_u32(&x->enc, 5, (x->io ? KDB_FEAT_STORE | KDB_FEAT_LOOKUP | KDB_FEAT_LOOKUP_BODY | KDB_FEAT_BATCH_STATUS | KDB_FEAT_FGP | KDB_FEAT_SIGW_MARK | KDB_FEAT_NOT_READ | KDB_FEAT_CATPROD | KDB_FEAT_SERVED : 0u) | KDB_FEAT_IMAGE) != 0 || kdb_enc_u32(&x->enc, 6, ZONE_IMAGE_VERSION) != 0 ||
        kdb_enc_end(&x->enc) != 0 || send_enc(x) != 0)
        return -1;
    return 0;
}

static int send_batch_begin(ctx_t *x, uint64_t id, uint8_t kind, uint64_t change_seq) {
    if (kdb_enc_begin(&x->enc, KDB_T_BATCH_BEGIN) != 0 || kdb_enc_u64(&x->enc, 1, id) != 0 ||
        kdb_enc_u8(&x->enc, 2, kind) != 0 || kdb_enc_u64(&x->enc, 3, change_seq) != 0 ||
        (x->req_id && kdb_enc_u64(&x->enc, 4, x->req_id) != 0) ||
        /* the CONFIG this batch numbers its views with: the Backend may have sent a newer one meanwhile (review db_ingest [1]) */
        (x->io && x->io->cfg.generation && kdb_enc_u64(&x->enc, 5, x->io->cfg.generation) != 0) || (x->one_view && kdb_enc_u8(&x->enc, 6, 1) != 0) ||
        kdb_enc_end(&x->enc) != 0 || send_enc(x) != 0)
        return -1;
    return 0;
}

/* dump mode: HELLO and the one startup batch.  Stream mode: HELLO went out at the handshake; BATCH_BEGIN goes out
 * once, just before the first thing of the batch is sent (an error before that leaves nothing half sent). */
static int send_simple_header(ctx_t *x) {
    if (x->fetch) return 0;                    /* D1a: the fetch stream has no batches */
    if (x->io) {
        if (x->batch_open) return 0;
        x->batch_open = true;
        x->npsent = 0;                         /* the Backend forgets the profiles at BATCH_BEGIN */
        return send_batch_begin(x, x->batch_id, x->batch_kind, x->change_seq);
    }
    if (x->batch_open) return 0;
    x->batch_open = true;
    x->npsent = 0;
    if (send_hello(x, x->drv->name, 0) != 0) return -1;
    return send_batch_begin(x, 1, KDB_BATCH_STARTUP, 0);
}

static int send_batch_end(ctx_t *x) {
    if (kdb_enc_begin(&x->enc, KDB_T_BATCH_END) != 0 || kdb_enc_u64(&x->enc, 1, x->io ? x->batch_id : 1) != 0 ||
        kdb_enc_u32(&x->enc, 2, x->n_zones) != 0 || kdb_enc_u32(&x->enc, 3, x->n_failed) != 0 ||
        kdb_enc_u32(&x->enc, 4, x->n_deleted) != 0 || ((x->sig_set || x->view_err) && kdb_enc_u8(&x->enc, 5, (uint8_t)((x->sig_set ? KDB_BEF_SIGNER_SET : 0) | (x->view_err ? KDB_BEF_VIEW_ERR : 0))) != 0) ||
        (x->view_err && x->io && x->io->vmask_len && kdb_enc_bytes(&x->enc, 6, x->io->vmask, x->io->vmask_len) != 0) ||    /* (0.8 K6: which views) */
        kdb_enc_end(&x->enc) != 0 || send_enc(x) != 0)
        return -1;
    return 0;
}

static bool names_equal(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    if (la > 1) la = dns_name_len_no_root(a, la);
    if (lb > 1) lb = dns_name_len_no_root(b, lb);
    return la == lb && strncasecmp(a, b, la) == 0;
}

/* A database error is a line of the log.  Of those that the fetch workers have, one in ten seconds: a database that is away fails every read of a fill, and the lines that were left out are counted. */
static _Thread_local bool t_fetch_worker;
static _Atomic int64_t g_fetch_err_ms;
static _Atomic unsigned g_fetch_err_n;
static void lg_db_err(const char *what, const char *m) {
    const char *sep = what[0] ? ": " : "", *code = server_code("(db.source.failed) ");
    if (!t_fetch_worker) {
        lg(LOG_ERR, "%s%s%s%s", code, what, sep, m);
        return;
    }
    if (!dns_said_once_per(&g_fetch_err_ms, dns_mono_ms(), 10000)) {
        atomic_fetch_add(&g_fetch_err_n, 1);
        lgd(2, "%s%s%s", what, sep, m);
        return;
    }
    const unsigned n = atomic_exchange(&g_fetch_err_n, 0);
    if (n) lg(LOG_ERR, "%s%s%s%s (and %u more errors of the reads of zones since the last such line)", code, what, sep, m, n);
    else lg(LOG_ERR, "%s%s%s%s", code, what, sep, m);
}

static int db_err_c(const db_driver_t *drv, db_conn_t *conn, char *errtext, size_t cap, int rc, const char *what) {
    const char *m = conn ? drv->errmsg(conn) : "?";
    lg_db_err(what, m);
    char shown[200];
    clean_reason(m, shown, sizeof(shown));
    snprintf(errtext, cap, "%s: %s", what, shown);
    return rc == DB_ERR_RETRY ? EXIT_RETRY : EXIT_ERROR;
}

/* A read ended with rc.  DB_ERR_DATA, a cell that is no value, is what the database has: a verdict, when the read was of one zone (a request of a fetch, a one-zone reload; a lookup: the zones that may have the
 * name).  In a read of several it says nothing of the others: no verdict on any, fetch_batch() reads them one by one.  The rows that are of no zone do not come here with it (karidns_profiles: the zones that name
 * the profile are refused, prof_cb(); the version of the schema: the driver's -1). */
static void data_note(ctx_t *x, int rc) {
    if (rc == DB_ERR_DATA && (x->fetch ? !x->fb || x->fb->n == 1 : x->one_zone)) x->verdict = true;
}

/* A zone that a fetch worker refuses is named in the log with its view and the reason (of a cell that is no value the table, the row and the column), once (of the last REF_SAID), and again when it was read well in between (lg_refused_forget()): the line is what an operator repairs the database with.
 * At most REF_LINES in REF_MS, as a damaged table can have a million such rows; the others are counted, and the count is said when the time is over (lg_refused_rest(), a worker that waits). */
#define REF_SAID 256
#define REF_LINES 20
#define REF_MS 10000
static pthread_mutex_t g_ref_lock = PTHREAD_MUTEX_INITIALIZER;
static struct { uint32_t h, z; } g_ref_said[REF_SAID];      /* the hash of the view, the zone and the reason (0: free), of the view and the zone */
static _Atomic unsigned g_ref_used;      /* the places of it that are taken */
static unsigned g_ref_at, g_ref_n;
static int64_t g_ref_ms;
static _Atomic unsigned g_ref_rest;
static uint32_t st_text_hash(const char *s);
static uint32_t ref_hash(const char *view, const char *zone) { return st_text_hash(view ? view : "?") * 31u ^ st_text_hash(zone); }
static void lg_refused(const char *view, const char *zone, const char *why) {
    const uint32_t z = ref_hash(view, zone);
    uint32_t h = st_text_hash(why) * 31u ^ z;
    if (h == 0) h = 1;
    const int64_t now = dns_mono_ms();
    bool say = true;
    pthread_mutex_lock(&g_ref_lock);
    for (unsigned i = 0; i < REF_SAID && say; i++) say = g_ref_said[i].h != h;
    if (say) {
        if (g_ref_n == 0 || now - g_ref_ms >= REF_MS) {
            g_ref_ms = now;
            g_ref_n = 0;
        }
        if (g_ref_n < REF_LINES) {
            g_ref_n++;
            const unsigned at = g_ref_at++ % REF_SAID;
            if (g_ref_said[at].h == 0) atomic_fetch_add(&g_ref_used, 1);
            g_ref_said[at].h = h;
            g_ref_said[at].z = z;
        } else {
            atomic_fetch_add(&g_ref_rest, 1);
            say = false;
        }
    }
    pthread_mutex_unlock(&g_ref_lock);
    if (say) lg(LOG_ERR, "%sview '%s': zone '%s' is refused: %s", server_code("(db.zone.rejected) "), view ? view : "?", zone, why);
    else lgd(2, "view '%s': zone '%s' is refused: %s", view ? view : "?", zone, why);
}
/* the zone was read and is good: the next refusal is said, the same one too */
static void lg_refused_forget(const char *view, const char *zone) {
    if (atomic_load(&g_ref_used) == 0) return;
    const uint32_t z = ref_hash(view, zone);
    pthread_mutex_lock(&g_ref_lock);
    for (unsigned i = 0; i < REF_SAID; i++)
        if (g_ref_said[i].h != 0 && g_ref_said[i].z == z) {
            g_ref_said[i].h = 0;
            atomic_fetch_sub(&g_ref_used, 1);
        }
    pthread_mutex_unlock(&g_ref_lock);
}
/* the count of those that were not named, when it is time */
static void lg_refused_rest(void) {
    if (atomic_load(&g_ref_rest) == 0) return;
    pthread_mutex_lock(&g_ref_lock);
    const unsigned n = dns_mono_ms() - g_ref_ms >= REF_MS ? atomic_exchange(&g_ref_rest, 0) : 0;
    pthread_mutex_unlock(&g_ref_lock);
    if (n) lg(LOG_ERR, "%u more refusals of zones were not named, a zone that was read more than once counted each time (`karicheck db` lists every zone that is refused, with the reason)", n);
}

/* A read of x failed on conn (its own connection, or that of the reader of the zones: run_task()); the reason goes to errtext.  Every read of a fetch comes here, so that a verdict is one line, whichever statement met the cell */
static int read_err(ctx_t *x, db_conn_t *conn, char *errtext, size_t cap, int rc, const char *what) {
    data_note(x, rc);
    if (rc == DB_ERR_DATA && x->fetch && conn) {
        const char *m = x->drv->errmsg(conn);
        if (x->verdict) lg_refused(x->ref_vname, x->fetch_name[0] ? x->fetch_name : "?", m);
        else lgd(2, "%s: %s (a read of several zones: they are read one by one)", what, m);
        char shown[200];
        clean_reason(m, shown, sizeof(shown));
        snprintf(errtext, cap, "%s: %s", what, shown);
        return EXIT_ERROR;
    }
    return db_err_c(x->drv, conn, errtext, cap, rc, what);
}
static int db_err(ctx_t *x, int rc, const char *what) { return read_err(x, x->conn, x->errtext, sizeof(x->errtext), rc, what); }

/* Forget the lists of the previous view (zones, metadata, keys).  The context keeps them after a run so that the owner
 * (main(), a test) can look at them; the next run starts empty. */
/* ---- D1a step 6: the apex of the zones whose summary is sent ---- */
#define APEX_ADR_MAX 128      /* address rows of one zone kept (8 targets of 8 addresses, twice for an NS target that is listed twice) */
#define APEX_XADR_MAX 64      /* ... and of the addresses of NS targets outside the zone (8 targets of 8 addresses; more are not read) */
typedef struct {
    ctx_t *x;
    zinfo_t *z;                       /* the zone being read (NULL: a zone whose summary is not sent) */
    int64_t cur;
    bool have, soa, ns_ok, oom;
    char mname[DNS_NAME_TEXT_SIZE], rname[DNS_NAME_TEXT_SIZE];
    uint32_t minimum, soa_ttl, ns_ttl;
    unsigned n_ns;
    size_t ns_len;
    char ns_lf[KDB_APEX_NS_BYTES + 1];
    /* the addresses of the zone whose owner is an NS target, as the rows come (id order); matched with the targets when the zone is done (the NS rows can follow them) */
    unsigned n_adr;
    struct { uint8_t type, alen; uint32_t ttl; uint8_t addr[16]; char name[DNS_NAME_TEXT_SIZE]; } adr[APEX_ADR_MAX];
    unsigned n_xadr;        /* the addresses of NS targets outside the zone (any zone of the source), as the rows come */
    struct { uint8_t type, alen; uint8_t addr[16]; char name[DNS_NAME_TEXT_SIZE]; } xadr[APEX_XADR_MAX];
} apex_acc_t;

static zinfo_t *zinfo_by_id(ctx_t *x, int64_t id) {         /* x->zones is in domains.id order */
    size_t lo = 0, hi = x->nz;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (x->zones[mid].id < id) lo = mid + 1;
        else hi = mid;
    }
    return lo < x->nz && x->zones[lo].id == id ? &x->zones[lo] : NULL;
}

/* a row of the zone in a list of many zones is no value: the zone is refused with the first reason.  false: out of memory */
static bool zinfo_note_bad(zinfo_t *z, const char *why) {
    if (z && !z->bad) z->bad = strdup(why);
    return !z || z->bad;
}

/* The glue of the zone: for each NS target (in the order of tag 20) that is at or below the apex, its A and AAAA rows in id order (the order of the zone: the
 * zone in memory answers a target with the RRs it has, in file order), without a row that repeats an address, with the lowest TTL of the rows of one type
 * (RFC 2181 5.2: an RRset has one TTL; the zone image harmonizes it).  More than KDB_APEX_GLUE_PER_NS addresses for one target make the zone keep no apex (the
 * answer of the zone in memory has at most 32, and the summary would differ).  Returns the length of the glue, -1 if there is no usable apex. */
static int apex_glue_build(const apex_acc_t *a, const char *apex_name, uint8_t out[KDB_APEX_GLUE_BYTES]) {
    size_t len = 0;
    unsigned idx = 0;
    for (const char *q = a->ns_lf; *q; idx++) {
        const char *e = strchr(q, '\n');
        size_t ql = e ? (size_t)(e - q) : strlen(q);
        char target[DNS_NAME_TEXT_SIZE];
        memcpy(target, q, ql);
        target[ql] = '\0';
        q = e ? e + 1 : q + ql;
        if (!domain_name_is_at_or_below(target, apex_name)) continue;
        uint32_t tmin[2] = { 0xFFFFFFFFu, 0xFFFFFFFFu };
        for (unsigned k = 0; k < a->n_adr; k++)
            if (strcasecmp(a->adr[k].name, target) == 0 && a->adr[k].ttl < tmin[a->adr[k].type == 28]) tmin[a->adr[k].type == 28] = a->adr[k].ttl;
        unsigned per = 0;
        for (unsigned k = 0; k < a->n_adr; k++) {
            if (strcasecmp(a->adr[k].name, target) != 0) continue;
            bool dup = false;
            for (unsigned j = 0; j < k && !dup; j++)
                dup = strcasecmp(a->adr[j].name, target) == 0 && a->adr[j].type == a->adr[k].type && memcmp(a->adr[j].addr, a->adr[k].addr, a->adr[k].alen) == 0;
            if (dup) continue;
            if (++per > KDB_APEX_GLUE_PER_NS || len + 6 + a->adr[k].alen > KDB_APEX_GLUE_BYTES) return -1;
            uint32_t ttl = tmin[a->adr[k].type == 28];
            out[len++] = (uint8_t)idx;
            out[len++] = (uint8_t)a->adr[k].type;
            out[len++] = (uint8_t)(ttl >> 24);
            out[len++] = (uint8_t)(ttl >> 16);
            out[len++] = (uint8_t)(ttl >> 8);
            out[len++] = (uint8_t)ttl;
            memcpy(out + len, a->adr[k].addr, a->adr[k].alen);
            len += a->adr[k].alen;
        }
    }
    return (int)len;
}

/* The addresses of the NS targets that are outside the zone, for the NOTIFY the Backend sends while the zone is out of memory (tag 22): for each such target (in
 * the order of tag 20) its A and AAAA rows in id order, without a repeated address, at most KDB_NOTIFY_ADDR_PER_NS for one target (a NOTIFY to the first
 * eight is enough; unlike the glue, more addresses do not take the apex away).  Returns the length written. */
static size_t apex_naddr_build(const apex_acc_t *a, const char *apex_name, uint8_t out[KDB_NOTIFY_ADDR_BYTES]) {
    size_t len = 0;
    unsigned idx = 0;
    for (const char *q = a->ns_lf; *q; idx++) {
        const char *e = strchr(q, '\n');
        size_t ql = e ? (size_t)(e - q) : strlen(q);
        char target[DNS_NAME_TEXT_SIZE];
        memcpy(target, q, ql);
        target[ql] = '\0';
        q = e ? e + 1 : q + ql;
        if (domain_name_is_at_or_below(target, apex_name)) continue;
        unsigned per = 0;
        for (unsigned k = 0; k < a->n_xadr && per < KDB_NOTIFY_ADDR_PER_NS; k++) {
            if (strcasecmp(a->xadr[k].name, target) != 0) continue;
            bool dup = false;
            for (unsigned j = 0; j < k && !dup; j++)
                dup = strcasecmp(a->xadr[j].name, target) == 0 && a->xadr[j].type == a->xadr[k].type && memcmp(a->xadr[j].addr, a->xadr[k].addr, a->xadr[k].alen) == 0;
            if (dup || len + 2 + a->xadr[k].alen > KDB_NOTIFY_ADDR_BYTES) continue;
            out[len++] = (uint8_t)idx;
            out[len++] = a->xadr[k].type;
            memcpy(out + len, a->xadr[k].addr, a->xadr[k].alen);
            len += a->xadr[k].alen;
            per++;
        }
    }
    return len;
}

static void apex_flush(apex_acc_t *a) {
    zinfo_t *z = a->z;
    a->z = NULL;
    if (!a->have || !z || z->apex || !a->soa || !a->ns_ok || a->n_ns == 0) return;
    uint8_t glue[KDB_APEX_GLUE_BYTES], naddr[KDB_NOTIFY_ADDR_BYTES];
    int gl = apex_glue_build(a, z->canon, glue);
    if (gl < 0) return;                                          /* more addresses than the summary carries: the zone is read for its SOA question */
    size_t nal = apex_naddr_build(a, z->canon, naddr);
    size_t lm = strlen(a->mname), lr = strlen(a->rname);
    lapex_t *p = malloc(sizeof(*p) + lm + lr + a->ns_len + 3 + (size_t)gl + nal);
    if (!p) {
        a->oom = true;
        return;
    }
    p->minimum = a->minimum;
    p->soa_ttl = a->soa_ttl;
    p->ns_ttl = a->ns_ttl;
    p->glue_len = (uint16_t)gl;
    p->naddr_len = (uint16_t)nal;
    memcpy(p->data, a->mname, lm + 1);
    memcpy(p->data + lm + 1, a->rname, lr + 1);
    memcpy(p->data + lm + lr + 2, a->ns_lf, a->ns_len + 1);
    if (gl) memcpy(p->data + lm + lr + 3 + a->ns_len, glue, (size_t)gl);
    if (nal) memcpy(p->data + lm + lr + 3 + a->ns_len + gl, naddr, nal);
    z->apex = p;
}

static int apex_cb(void *ud, const db_apex_row_t *row) {
    apex_acc_t *a = ud;
    if (!a->have || row->domain_id != a->cur) {
        apex_flush(a);
        a->have = true;
        a->cur = row->domain_id;
        a->z = zinfo_by_id(a->x, row->domain_id);
        if (a->z && !(a->z->summary && a->z->want && !a->z->apex)) a->z = NULL;
        a->soa = false;
        a->ns_ok = true;
        a->n_ns = 0;
        a->ns_len = 0;
        a->ns_lf[0] = '\0';
        a->ns_ttl = 0;
        a->n_adr = 0;
        a->n_xadr = 0;
    }
    if (!a->z || a->oom) return a->oom ? 1 : 0;
    if (row->bad) {                                             /* (the zone is refused, as its body would be: no apex) */
        a->ns_ok = false;
        return zinfo_note_bad(a->z, row->bad) ? 0 : (a->oom = true);
    }
    uint32_t deft = a->x->opts.default_ttl ? a->x->opts.default_ttl : PDNS_DEFAULT_TTL;
    uint32_t ttl = row->ttl_null ? deft : (row->ttl < 0 ? 0 : row->ttl > PDNS_MAX_TTL ? PDNS_MAX_TTL : (uint32_t)row->ttl);
    if (row->addr_type && row->name && a->z->canon) {           /* an address of a name outside the zone (the third part of the scan): for the NOTIFY the Backend sends */
        char xn[DNS_NAME_TEXT_SIZE];
        if (pdns_apex_name(row->name, xn) && !domain_name_is_at_or_below(xn, a->z->canon)) {
            if (a->n_xadr < APEX_XADR_MAX) {
                size_t xl = pdns_apex_addr(row->addr_type, row->content, a->xadr[a->n_xadr].addr);
                if (xl != 0) {                                  /* (a row that is no address is of no use to a NOTIFY; the zone's own apex does not depend on it) */
                    a->xadr[a->n_xadr].type = (uint8_t)row->addr_type;
                    a->xadr[a->n_xadr].alen = (uint8_t)xl;
                    snprintf(a->xadr[a->n_xadr].name, sizeof(a->xadr[0].name), "%s", xn);
                    a->n_xadr++;
                }
            }
            return 0;
        }
    }
    if (row->addr_type) {                                       /* an A or AAAA row of a name that is the target of an NS record of the zone */
        char on[DNS_NAME_TEXT_SIZE];
        if (a->n_adr == APEX_ADR_MAX || !row->name || !pdns_apex_name(row->name, on)) {
            a->ns_ok = false;
            return 0;
        }
        size_t al = pdns_apex_addr(row->addr_type, row->content, a->adr[a->n_adr].addr);
        if (al == 0) {
            a->ns_ok = false;                                   /* not an address: the zone would be rejected, it has no apex */
            return 0;
        }
        a->adr[a->n_adr].type = (uint8_t)row->addr_type;
        a->adr[a->n_adr].alen = (uint8_t)al;
        a->adr[a->n_adr].ttl = ttl;
        snprintf(a->adr[a->n_adr].name, sizeof(a->adr[0].name), "%s", on);
        a->n_adr++;
        return 0;
    }
    if (row->is_soa) {
        if (a->soa || !row->content) return 0;                  /* (the first enabled SOA is the zone's, as in the zone list) */
        a->soa = pdns_soa_apex(row->content, a->mname, a->rname, &a->minimum);
        a->soa_ttl = ttl;
        return 0;
    }
    char nm[DNS_NAME_TEXT_SIZE];
    if (!row->content || !pdns_apex_name(row->content, nm)) {
        a->ns_ok = false;                                       /* an NS record that is not a name: the zone image would not have it */
        return 0;
    }
    size_t l = strlen(nm);
    for (const char *q = a->ns_lf; *q;) {                        /* the same target twice is one RR */
        const char *e = strchr(q, '\n');
        size_t ql = e ? (size_t)(e - q) : strlen(q);
        if (ql == l && strncasecmp(q, nm, l) == 0) return 0;
        if (!e) break;
        q = e + 1;
    }
    if (a->n_ns == KDB_APEX_NS_MAX || a->ns_len + (a->n_ns ? 1 : 0) + l > KDB_APEX_NS_BYTES) {
        a->ns_ok = false;                                       /* more than the summary can carry: the answer would miss NS records */
        return 0;
    }
    if (a->n_ns) a->ns_lf[a->ns_len++] = '\n';
    memcpy(a->ns_lf + a->ns_len, nm, l + 1);
    a->ns_len += l;
    a->ns_ttl = a->n_ns == 0 || ttl < a->ns_ttl ? ttl : a->ns_ttl;          /* RFC 2181 5.2: the RRset has the lowest TTL of its RRs (the zone image harmonizes the same way) */
    a->n_ns++;
    return 0;
}

/* the rows of scan_apex_in(): untrusted, a row of a zone that was not asked for stops the scan (an error: the result is not the statement's) */
typedef struct { apex_acc_t *a; const int64_t *ids; size_t n; bool stray; int64_t stray_id; } apex_in_t;
static int apex_in_cb(void *ud, const db_apex_row_t *row) {
    apex_in_t *t = ud;
    if (!bsearch(&row->domain_id, t->ids, t->n, sizeof(*t->ids), cmp_i64)) {
        t->stray = true;
        t->stray_id = row->domain_id;
        return 1;
    }
    return apex_cb(t->a, row);
}

/* The apex of the zones in zones[] that are sent as summaries and have none yet.  Zones with location tags or tinydns attributes (the extension
 * tables, B8) can answer differently for different clients: they get none (the Backend then reads the zone to answer an SOA question).
 * 0, or a db_err() status. */
static int apex_gather(ctx_t *x) {
    if (!x->drv->scan_apex) return 0;
    size_t nsum = 0;
    for (size_t i = 0; i < x->nz; i++) nsum += x->zones[i].summary && x->zones[i].want && !x->zones[i].apex ? 1 : 0;
    if (nsum == 0) return 0;
    apex_acc_t a;
    memset(&a, 0, sizeof(a));
    a.x = x;
    int rc = 0;
    /* x->zones is the whole list of the source only in a pass; a fetch (one zone, a batch) has the zones it asked for, and a scan of the table for them would read
     * the apex of every zone of the source (a summary fetch of one zone did, before 0.7) */
    const bool whole = !x->fetch && !x->fb && !x->only_name;
    if (whole && nsum * 4 >= x->nz) {                            /* many zones: one scan of the table */
        rc = x->drv->scan_apex(x->conn, NULL, apex_cb, &a);
        if (rc == 0) apex_flush(&a);
    } else if (x->drv->scan_apex_in) {                           /* 0.7: DB_IN_MAX zones a statement (x->zones is in id order) */
        int64_t ids[DB_IN_MAX];
        size_t k = 0;
        for (size_t i = 0; i <= x->nz && rc == 0 && !a.oom; i++) {
            if (i < x->nz && x->zones[i].summary && x->zones[i].want && !x->zones[i].apex) ids[k++] = x->zones[i].id;
            if (k == 0 || (k < DB_IN_MAX && i < x->nz)) continue;
            apex_in_t t = { &a, ids, k, false, 0 };
            a.have = false;
            rc = x->drv->scan_apex_in(x->conn, ids, k, apex_in_cb, &t);
            if (t.stray) {
                lg(LOG_ERR, "reading the apex of the zones: the result has a row of domain id %lld, which was not asked for", (long long)t.stray_id);
                snprintf(x->errtext, sizeof(x->errtext), "reading the apex of the zones: the result has a row of domain id %lld, which was not asked for", (long long)t.stray_id);
                return a.oom ? (x->oom = true, EXIT_ERROR) : EXIT_ERROR;
            }
            if (rc == 0) apex_flush(&a);
            k = 0;
        }
    } else {
        for (size_t i = 0; i < x->nz && rc == 0 && !a.oom; i++) {
            if (!(x->zones[i].summary && x->zones[i].want && !x->zones[i].apex)) continue;
            a.have = false;
            rc = x->drv->scan_apex(x->conn, &x->zones[i].id, apex_cb, &a);
            if (rc == 0) apex_flush(&a);
        }
    }
    if (a.oom) return x->oom = true, EXIT_ERROR;
    if (rc != 0) return db_err(x, rc, "reading the apex of the zones");
    if (x->has_ext) {
        eset_t ex;
        memset(&ex, 0, sizeof(ex));
        if (whole || !x->drv->scan_ext_in) {
            rc = eset_load(x->drv, x->conn, NULL, &ex);
        } else {                                                 /* 0.7: the tables of the zones that have an apex, not all of them (ascending ids: the sets stay sorted) */
            int64_t ids[DB_IN_MAX];
            size_t k = 0;
            for (size_t i = 0; i <= x->nz && rc == 0; i++) {
                if (i < x->nz && x->zones[i].apex) ids[k++] = x->zones[i].id;
                if (k == 0 || (k < DB_IN_MAX && i < x->nz)) continue;
                rc = eset_load_in(x->drv, x->conn, ids, k, &ex);
                k = 0;
            }
        }
        if (rc != 0) {
            bool oom = ex.oom;
            eset_free(&ex);
            return oom ? (x->oom = true, EXIT_ERROR) : db_err(x, rc, "reading the tags and tinydns attributes");
        }
        for (size_t i = 0; i < x->nz; i++) {
            zinfo_t *z = &x->zones[i];
            if (!z->apex) continue;
            size_t t = eset_lower_tags(ex.tags, ex.nt, z->id), d = eset_lower_td(ex.td, ex.nd, z->id), g = eset_lower_defs(ex.defs, ex.ng, z->id);
            if ((t < ex.nt && ex.tags[t].domain_id == z->id) || (d < ex.nd && ex.td[d].domain_id == z->id) || (g < ex.ng && ex.defs[g].domain_id == z->id)) {
                free(z->apex);
                z->apex = NULL;
            }
        }
        eset_free(&ex);
    }
    return 0;
}

static void ctx_view_reset(ctx_t *x) {
    for (size_t i = 0; i < x->nz; i++) {
        free(x->zones[i].name);
        free(x->zones[i].type);
        free(x->zones[i].master);
        free(x->zones[i].canon);
        free(x->zones[i].bad);
        free(x->zones[i].apex);
    }
    free(x->zones);
    x->zones = NULL;
    x->nz = x->zcap = 0;
    mset_free(&x->meta);
    eset_free(&x->ext);
    x->has_ext = false;
    producers_free(x);
    free(x->keys);
    x->keys = NULL;
    x->nk = x->kcap = 0;
    free(x->chg);
    x->chg = NULL;
    x->nchg = x->cchg = 0;
    free(x->wl);
    x->wl = NULL;
    x->nwl = 0;
    for (size_t i = 0; i < x->nprofs; i++) {
        free(x->profs[i].name);
        free(x->profs[i].text);
    }
    free(x->profs);
    x->profs = NULL;
    x->nprofs = x->cprofs = 0;
    x->prof_oom = false;
    for (size_t i = 0; i < x->chk_ncat; i++) free(x->chk_cat[i]);       /* B12 */
    free(x->chk_cat);
    x->chk_cat = NULL;
    x->chk_ncat = x->chk_ccat = 0;
    for (size_t i = 0; i < x->chk_nmap; i++) free(x->chk_map[i].view);
    free(x->chk_map);
    x->chk_map = NULL;
    x->chk_nmap = x->chk_cmap = 0;
}

/* a zone the Backend has and the database no longer lists */
typedef struct { char name[DNS_NAME_TEXT_SIZE]; int64_t source_id; } gone_t;

static int send_delete(ctx_t *x, const gone_t *g) {
    if (send_simple_header(x) != 0) return -1;
    if (kdb_enc_begin(&x->enc, KDB_T_ZONE_DELETE) != 0 || kdb_enc_u16(&x->enc, 1, x->view) != 0 ||
        kdb_enc_name(&x->enc, 2, g->name) != 0 || kdb_enc_i64(&x->enc, 3, g->source_id) != 0 || kdb_enc_end(&x->enc) != 0)
        return -1;
    x->n_deleted++;
    if (x->io && !x->fetch) sv_gone(x->io, &x->io->vst[x->vslot], g->source_id, g->name);
    return send_enc(x);
}

/* is the zone in the set of the zones that wait for the signer?  (Its change was seen and its reading held back; it is read as soon as a batch does not hold it back.) */
static bool sigw_has(const vstate_t *vs, int64_t id) {
    size_t lo = 0, hi = vs->nsigw;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (vs->sigw[mid].id < id) lo = mid + 1;
        else hi = mid;
    }
    return lo < vs->nsigw && vs->sigw[lo].id == id && vs->sigw[lo].name;
}

/* 0.7 signer-wait without the store protocol: ZONE_HOLD for the zone (its database name, made canonical; one that cannot be is not the Backend's).  0, or -1 (the stream: x->io_error). */
static int send_zone_hold(ctx_t *x, int64_t id, const char *name, uint8_t state) {
    char canon[DNS_NAME_TEXT_SIZE];
    if (!name || !pdns_canonical_zone_name(name, canon) || st_bad_id(id, canon)) return 0;      /* (round 3 review, L5: the Backend refuses a hold with an id that is not above 0) */
    if (send_simple_header(x) != 0 || kdb_enc_begin(&x->enc, KDB_T_ZONE_HOLD) != 0 || kdb_enc_u16(&x->enc, 1, x->view) != 0 || kdb_enc_name(&x->enc, 2, canon) != 0 ||
        kdb_enc_i64(&x->enc, 3, id) != 0 || kdb_enc_u8(&x->enc, 4, state) != 0 || kdb_enc_end(&x->enc) != 0 || send_enc(x) != 0) {
        x->io_error = true;
        return -1;
    }
    return 0;
}

/* signer-wait: the set of zones that wait for the signer after a plan: the zones skipped now, and the zones that waited before and are still waiting (a
 * zone of the list that is not read now; for the plan of one zone only that zone is looked at; with the whole list a zone that is gone from the database
 * leaves the set).  io->status_dirty when the set changed.  0, or -1 on out of memory. */
static int sigw_update(struct lio *io, vstate_t *vs, ctx_t *x, bool one, const int64_t *skip, size_t nskip) {
    sigw_clean(vs);
    if (nskip == 0 && vs->nsigw == 0) return 0;
    size_t cap = vs->nsigw + nskip;
    /* The new array is built first and the old one is not touched until it is complete: on out of memory the set is as it was (the names of the entries
     * kept are shared by both arrays, the names of the entries dropped are freed afterwards, the names made for this call are freed on failure). */
    struct sigw *nw = malloc((cap ? cap : 1) * sizeof(*nw));
    unsigned char *isnew = calloc(cap ? cap : 1, 1), *kept = calloc(vs->nsigw ? vs->nsigw : 1, 1);
    if (!nw || !isnew || !kept) {
        free(nw);
        free(isnew);
        free(kept);
        return -1;
    }
    size_t n = 0, a = 0, b = 0;
    bool changed = false;
    while (a < vs->nsigw || b < nskip) {
        const struct sigw *old = a < vs->nsigw ? &vs->sigw[a] : NULL;
        const zinfo_t *nz = b < nskip ? &x->zones[skip[b]] : NULL;
        if (old && (!nz || old->id <= nz->id)) {
            bool same = nz && old->id == nz->id;
            if (same) b++;
            const size_t oi = a++;
            /* an old entry stays when the zone is still waiting: skipped now (same), or, in a plan of the whole list, still listed and not read; in the
             * plan of one zone, any entry of another zone */
            bool keep = same;
            if (!same) {
                const zinfo_t *found = NULL;
                size_t lo = 0, hi = x->nz;
                while (lo < hi) {
                    size_t mid = lo + (hi - lo) / 2;
                    if (x->zones[mid].id < old->id) lo = mid + 1;
                    else hi = mid;
                }
                if (lo < x->nz && x->zones[lo].id == old->id) found = &x->zones[lo];
                keep = one ? !(found && found->want) : (found && !found->want);
            }
            if (!keep) {
                changed = true;
                continue;
            }
            kept[oi] = 1;
            nw[n++] = *old;
        } else {
            char *nm = strdup(nz->name ? nz->name : "?");
            if (!nm) {
                for (size_t i = 0; i < n; i++)
                    if (isnew[i]) free(nw[i].name);
                free(nw);
                free(isnew);
                free(kept);
                return -1;
            }
            isnew[n] = 1;
            const int64_t now = dns_mono_ms();
            nw[n++] = (struct sigw){ .id = nz->id, .name = nm, .since = now, .old_since = now };
            b++;
            changed = true;
        }
    }
    /* 0.7 signer-wait without the store protocol: the Backend is told which zones wait (it keeps their version in memory, memory-limit does not take it out) and which do not any more
     * (their version follows, or they are no longer the signer's): ZONE_HOLD */
    int rc = 0;
    if (!x->store_proto && x->io) {
        for (size_t i = 0; i < vs->nsigw && rc == 0; i++)
            if (!kept[i]) rc = send_zone_hold(x, vs->sigw[i].id, vs->sigw[i].name, KDB_HOLD_RELEASE);
        for (size_t i = 0; i < n && rc == 0; i++)          /* (a request whose zone is on the list already is told that it waits) */
            if (isnew[i] || (one && x->req_id && nskip && nw[i].id == x->zones[skip[0]].id)) rc = send_zone_hold(x, nw[i].id, nw[i].name, KDB_HOLD_KEEP);
    }
    for (size_t i = 0; i < vs->nsigw; i++)
        if (!kept[i]) free(vs->sigw[i].name);
    free(isnew);
    free(kept);
    free(vs->sigw);
    vs->sigw = nw;
    vs->nsigw = n;
    if (changed) io->status_dirty = true;
    return rc;
}

/* a plan of the whole list: the entries of the zones that are no longer listed (deleted from the database) go; x->zones is sorted by id */
static void cov_prune(vstate_t *vs, const ctx_t *x) {
    size_t w = 0;
    for (size_t i = 0; i < vs->ncov; i++) {
        size_t lo = 0, hi = x->nz;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (x->zones[mid].id < vs->cov[i].id) lo = mid + 1;
            else hi = mid;
        }
        if (lo < x->nz && x->zones[lo].id == vs->cov[i].id) vs->cov[w++] = vs->cov[i];
    }
    vs->ncov = w;
}

static int one_unreadable(ctx_t *x, const char *zone, int64_t id);
/* Stream mode, one source: which zones to read (zinfo.want) and which to delete.  Called inside the snapshot, after
 * list_zones.  compare_all: read every listed zone (the digest gate then decides what is sent).  0, -1 (out of memory, or the output failed),
 * or -2 (the signer's state or the metadata X-KARIDNS-SIGNER could not be read: x->st.dberr; the zones are not sent without knowing),
 * or -3 (a one-zone request: the zone is not deleted, as its domain has a name that cannot be read, or that could not be looked for: x->errtext). */
static int plan_diff(ctx_t *x, const db_schema_info_t *si, const char *only_zone, gone_t **gone_out, size_t *ngone_out,
                     bool *have_seq, uint64_t *new_seq) {
    struct lio *io = x->io;
    vstate_t *vs = &io->vst[x->vslot];
    bool compare_all = x->reconcile || x->force || only_zone != NULL;
    bool lost = false;                       /* the positions of vstate_t.cov mean nothing: the change log was reset, pruned or could not be read */
    *have_seq = false;
    x->plan_pos_ok = false;
    x->plan_epoch[0] = '\0';
    if (!only_zone) {
        if (si->has_changes) {
            uint64_t mx = 0;
            int cr = x->drv->changes_max ? x->drv->changes_max(x->conn, &mx) : DB_ERR_UNAVAILABLE;
            if (cr == 0 && x->drv->server_epoch) cr = x->drv->server_epoch(x->conn, x->plan_epoch, sizeof(x->plan_epoch));
            if (cr == 0) {
                *have_seq = true;
                *new_seq = mx;
                if (!vs->seq_valid) {
                    compare_all = true;
                } else if (strcmp(x->plan_epoch, vs->pepoch) != 0) {      /* (review of #424: server_epoch(), st_ident()) */
                    lg(LOG_NOTICE, "view '%s': the database server was restarted, recovered from a crash or is another one since the change log was read; "
                                   "comparing every zone", io->vnames[x->vslot]);
                    compare_all = true;
                    lost = true;
                } else if (mx < vs->seq) {
                    lg(LOG_NOTICE, "view '%s': the change log was reset (seq %llu < %llu); comparing every zone",
                       io->vnames[x->vslot], (unsigned long long)mx, (unsigned long long)vs->seq);
                    compare_all = true;
                    lost = true;
                } else if (mx > vs->seq || x->drv->changes_unsettled) {      /* PostgreSQL: rows beyond the cursor may be visible */
                    uint64_t last = 0;
                    bool gap = false;
                    /* the position the read before left, when the last load ended at this cursor (else every row from it: vs_cursor()) */
                    if (vs->chpos.cursor == vs->seq && vs->chpos.seq == 0) x->plan_pos = vs->chpos;
                    else db_change_pos_init(&x->plan_pos, vs->seq);
                    cr = x->drv->changes_since(x->conn, &x->plan_pos, chg_cb, x, &last, &gap);
                    x->plan_pos_ok = cr == 0 && !gap;
                    if (x->oom) return -1;
                    if (cr != 0) {
                        lg(LOG_WARNING, "view '%s': cannot read the change log (%s); comparing every zone",
                           io->vnames[x->vslot], x->drv->errmsg(x->conn));
                        compare_all = true;
                        lost = true;
                    } else if (gap && x->plan_pos.bad[0]) {
                        lg(LOG_ERR, "view '%s': a row of the change log names no zone (%s); comparing every zone", io->vnames[x->vslot], x->plan_pos.bad);
                        compare_all = true;
                        lost = true;
                    } else if (gap) {
                        lg(LOG_NOTICE, "view '%s': rows of the change log after seq %llu were pruned; comparing every zone",
                           io->vnames[x->vslot], (unsigned long long)vs->seq);
                        compare_all = true;
                        lost = true;
                    }
                }
            } else {
                lg(LOG_WARNING, "view '%s': cannot read the change log (%s); comparing every zone", io->vnames[x->vslot],
                   x->drv->errmsg(x->conn));
                compare_all = true;
                lost = true;
            }
        } else if (!vs->nolog_warned) {
            vs->nolog_warned = true;
            lg(LOG_NOTICE, "view '%s': the database has no usable karidns_changes table; zones are compared by serial only (apply "
                           "db/karidns_ext.*.sql, or on PostgreSQL db/karidns_ext_v1_to_v2.pgsql.sql, to notice edits that keep the "
                           "serial; 'karictl reload <zone>' reads one zone)",
               io->vnames[x->vslot]);
        }
        if (lost) cov_clear(vs);
        if (x->nchg > 1) qsort(x->chg, x->nchg, sizeof(int64_t), cmp_i64);
    }
    /* item C: a one-zone reload reads a signer zone that does not wait, or with `force`; the rows of its change log up to now are in what it reads (the snapshot is open: the zone is read in the
     * same one), so the poll of the auto reload must not take them for a change later.  Only the signer's zones are remembered (a few entries, not one per zone).
     * 0.8: a version that waits for the signer is held, as an auto batch holds it (hold_one; below, by the wait set), when the Backend has a version of the zone. */
    idset_t wset = { 0 };
    if (only_zone && x->nz == 1 && si->has_changes && x->io->cfg.signer_wait && x->drv->changes_max) {
        uint64_t m = 0;
        int64_t zero = 0;
        bool yes = false;
        uint64_t xs[COV_XIDS];
        unsigned nx = 0;
        if (cov_read(x, x->zones[0].id, &m, xs, &nx) == 0) {
            int ign = 0;
            (void)zones_are_signers(x, &zero, 1, &yes, &ign);            /* (out of memory or a read error: no cover mark, the zone may be listed once more) */
            bool wait = false;
            if (yes) {
                const int wr = one_waits(x, vs, x->zones[0].id, &wait);
                if (wr != 0) {
                    x->st.dberr = wr;
                    return wr == SIGW_OOM ? -1 : -2;
                }
            }
            if (wait) {
                if (idset_add_cb(&wset, x->zones[0].id) != 0) return -1;
            } else if (yes) {
                if (cov_set(vs, x->zones[0].id, m, xs, nx) != 0) return -1;
            } else {
                cov_del(vs, x->zones[0].id);
            }
        }
    }
    /* 0.7 signer-wait (d): the first load of this loader (a start of it or of the server, new sources) compares every zone; the zones that wait for the signer as the database says it are
     * held back as an auto batch holds them, when the Backend has a version of them (its memory: it keeps it, ZONE_HOLD), else read as they are and said to be (KDB_HOLD_UNSIGNED) */
    if ((x->reconcile || x->hold_all) && !x->force && !only_zone && !x->store_proto) {      /* (hold_all: a reload of every zone keeps the holds the same way) */
        int wr = signer_wait_set(x, false, &wset, true);
        if (wr == 0 && x->hold_all) wr = listed_waits(x, vs, &wset);
        if (wr != 0) {
            x->st.dberr = wr;
            return wr == SIGW_OOM ? -1 : -2;
        }
    }
    uint32_t gen = ++io->gen;
    fev_drain(io, only_zone ? -1 : (int)x->vslot);
    int64_t *aff = NULL;                     /* 0.8 A10: the catalog producers that the changed domains touch */
    size_t naff = 0;
    if (!compare_all && (x->nchg > 0 || pc_any())) {
        int ar = producers_affected(x, x->chg, x->nchg, &aff, &naff);
        if (ar != 0) {
            free(wset.v);
            x->st.dberr = ar;                 /* (an EXIT_* status; db_err() has said what) */
            return -4;
        }
    }
    int64_t *skip = NULL;                    /* signer-wait: the indexes (in x->zones) of the zones not read because the signer keeps them */
    size_t nskip = 0, cskip = 0;
    for (size_t i = 0; i < x->nz; i++) {
        zinfo_t *z = &x->zones[i];
        z->want = false;
        z->changed = false;
        z->summary = false;
        if (!z->canon) {
            z->want = compare_all || (z->bad && chg_has(x, z->id));      /* an unusable name is reported when everything is compared (one that is no value: also when it became so) */
            continue;
        }
        inv_ent_t *e = inv_find(&io->inv, x->vslot, z->canon);
        if (e) {
            e->mark = gen;
            e->fetched = false;
        }
        /* D1a: a zone that is not in the Backend's memory (INVENTORY resident 0) is not sent by a full comparison: the Backend fetches it
         * when it needs it (the second stream).  A zone that changed (serial, change log) is still sent, as before. */
        bool cold = e && e->known && !e->resident;
        const bool whole = only_zone && x->refused;           /* (0.8: the Backend took the summary of this zone and refused its body since: read with its data) */
        z->g_ok = e && e->known && !e->dirty;
        if (z->g_ok) {
            z->g_source = e->source_id;
            z->g_serial = e->serial;
            memcpy(z->g_digest, e->digest, KDB_DIGEST_LEN);
        }
        bool changed = chg_has(x, z->id);
        if (!changed && zinfo_is_producer(z) && naff && bsearch(&z->id, aff, naff, sizeof(int64_t), cmp_i64)) changed = true;      /* 0.8 A10: a member of the catalog came, left or changed */
        z->changed = changed;
        if (zone_type_reason(z->type)) {
            z->want = compare_all || changed;      /* not loadable: reported again only when something happened to it */
        } else {
            /* B7b: a secondary zone has no SOA of its own to compare (what the Backend transferred is its business, and its inventory
             * serial is the 0 it was sent with); the change log, the digest and the source id decide */
            bool base = (compare_all && !cold) || whole || !e || !e->known || e->dirty || e->source_id != z->id;
            bool moved = !base && (changed || sigw_has(vs, z->id) || (!zone_sec_kind(z->type) && !zinfo_is_producer(z) && (!z->has_serial || z->serial != e->serial)));      /* (e is there when base is false; a catalog's serial is made, not the database's: only a change of it or of its members counts) */
            z->want = base || moved;
            /* 0.6.0 item C (signer-wait): a zone the signer keeps signed (metadata X-KARIDNS-SIGNER=1) that changed in the database is not read because of
             * the change log or its serial (an auto batch): the Backend keeps the version it has until the signer has signed the change and asks for a
             * reload (a reload request, or karictl reload, which read the zone as it is).  A zone the Backend does not have, a full comparison and a zone
             * the Backend refused read it as it is. */
            const bool inw = idset_has(&wset, z->id);
            const bool have = e && e->known && !e->dirty && e->source_id == z->id;
            if (inw && !have && send_zone_hold(x, z->id, z->name, KDB_HOLD_UNSIGNED) != 0) {      /* (the Backend has nothing signed of it: read as it is, and said) */
                free(skip);
                free(wset.v);
                return -1;
            }
            if ((z->want && !base && sigw_auto(x)) || (inw && have)) {       /* a candidate: the metadata of all of them is read below, in one go */
                if (nskip == cskip) {
                    size_t nc = cskip ? cskip * 2 : 64;
                    int64_t *ns = realloc(skip, nc * sizeof(*ns));
                    if (!ns) {
                        free(skip);
                        free(wset.v);
                        return -1;
                    }
                    skip = ns;
                    cskip = nc;
                }
                skip[nskip++] = (int64_t)i;
            }
        }
        /* D1a milestone 4 (design 3.3, 6.3): with memory-limit the Backend keeps the data of the zones that are asked for, not of all of them.  A zone it
         * has no data of (new to it, or in its directory only) is sent as a summary: settings, serial, SOA timers.  The data comes when a query, a transfer
         * or the warm-up asks for it (the fetch stream).  A zone it has in memory is sent whole, as before. */
        z->summary = x->dir_only && z->want && !whole && z->canon && z->has_serial && !zone_type_reason(z->type) && zone_sec_kind(z->type) == KDB_ZK_PRIMARY &&
                     !(e && e->known && e->resident) && !zinfo_is_producer(z);      /* (a catalog's serial is made from its members: it is sent whole) */
    }
    free(wset.v);
    free(aff);
    if (nskip) {                                         /* the candidates: those that are signed by the signer are not read now (skip keeps only them) */
        bool *yes = malloc(nskip * sizeof(*yes));
        if (!yes) {
            free(skip);
            return -1;
        }
        int dberr = 0;
        const int zr = zones_are_signers(x, skip, nskip, yes, &dberr);
        if (zr != 0) {                                    /* (the zones are not sent without knowing: the load is made again) */
            free(yes);
            free(skip);
            x->st.dberr = dberr;
            return zr;
        }
        size_t w = 0;
        for (size_t k = 0; k < nskip; k++) {
            if (!yes[k]) continue;
            zinfo_t *sz = &x->zones[skip[k]];
            sz->want = false;
            sz->summary = false;
            skip[w++] = skip[k];
        }
        free(yes);
        nskip = w;
    }
    if (!only_zone) cov_prune(vs, x);
    if (sigw_update(io, vs, x, only_zone != NULL, skip, nskip) != 0) {
        free(skip);
        return -1;
    }
    free(skip);
    /* what the Backend has and the database no longer lists */
    gone_t *gone = NULL;
    size_t ng = 0, cg = 0;
    char only_canon[DNS_NAME_TEXT_SIZE];
    bool have_only = only_zone && pdns_canonical_zone_name(only_zone, only_canon);
    /* B13: a one-zone request asks the inventory for that one name (names are unique per view); the walk over every entry is only for a
     * full comparison */
    inv_ent_t *one = (only_zone && have_only) ? inv_find(&io->inv, x->vslot, only_canon) : NULL;
    for (size_t b = 0; b < (only_zone ? (one ? 1u : 0u) : io->inv.nb); b++) {
        for (inv_ent_t *e = only_zone ? one : io->inv.tab[b]; e; e = only_zone ? NULL : e->next) {
            if (e->vslot != x->vslot || e->mark == gen || !(e->known || e->refused)) continue;
            const zinfo_t *there = zinfo_by_id(x, e->source_id);
            if (there && there->bad && !there->canon) continue;      /* its domain is listed with a name that is no value: not deleted, it keeps the data of before */
            if (only_zone && one_unreadable(x, e->name, e->source_id > 0 ? e->source_id : 0) != 0) {      /* (a one-zone reload looks for the name: the domain may be there and its name be no value) */
                free(gone);
                return -3;
            }
            if (ng == cg) {
                size_t nc = cg ? cg * 2 : 16;
                gone_t *n = realloc(gone, nc * sizeof(*n));
                if (!n) {
                    free(gone);
                    return -1;
                }
                gone = n;
                cg = nc;
            }
            snprintf(gone[ng].name, sizeof(gone[ng].name), "%s", e->name);
            gone[ng].source_id = e->source_id;
            ng++;
        }
    }
    *gone_out = gone;
    *ngone_out = ng;
    return 0;
}

/* ---- karidns_domain_views (design 3.7, 7.1, D6) ----
 * A view that uses the global source takes the zones the mapping gives it.  A domain without any row goes to every such
 * view; a domain with rows goes to the views they name and to no other (a row that names a view this server does not have
 * for this source is logged and ignored, so a zone meant for another server's view is not served here by mistake).  The
 * names are compared in C, case-insensitively like view names everywhere else, never with an SQL collation. */
typedef struct {
    ctx_t *x;
    int64_t *any, *mine, *known;          /* domain ids that have a row / a row for this view / a row for any view of this
                                             source (stream mode), ascending */
    size_t nany, cany, nmine, cmine, nknown, cknown;
    bool oom;
    char unk[3][64];                      /* names of views that are not views of this source (the first few) */
    size_t nunk;
    unsigned long unk_rows;
} mapctx_t;

static int push_id(int64_t **v, size_t *n, size_t *cap, int64_t id) {
    if (*n && (*v)[*n - 1] == id) return 0;                 /* the rows come in domain_id order */
    if (*n >= *cap) {
        size_t nc = *cap ? *cap * 2 : 256;
        int64_t *nv = realloc(*v, nc * sizeof(*nv));
        if (!nv) return -1;
        *v = nv;
        *cap = nc;
    }
    (*v)[(*n)++] = id;
    return 0;
}

static bool catprod_flag(const ctx_t *x) {
    if (x->fetch) return x->catprod_flag;
    return x->io ? x->io->cfg.catprod : true;
}

static const char *x_vname(const ctx_t *x) {
    if (x->fetch) return x->ref_vname ? x->ref_vname : "";
    return x->io && (size_t)x->vslot < x->io->nvn ? x->io->vnames[x->vslot] : "";
}

static bool view_uses_shared_source(const struct lio *io, const char *name) {
    for (size_t i = 0; i < io->cfg.nviews; i++)
        if (io->cfg.views[i].shared && strcasecmp(io->cfg.views[i].name, name) == 0) return true;
    return false;
}

static int map_cb(void *ud, int64_t did, const char *vn) {
    mapctx_t *m = ud;
    if (push_id(&m->any, &m->nany, &m->cany, did) != 0) return m->oom = true;
    if (!vn) {                                              /* the name is no value: the zone may be this view's, so it is kept and refused (its data of before stay), never taken for deleted */
        if (push_id(&m->mine, &m->nmine, &m->cmine, did) != 0 || push_id(&m->known, &m->nknown, &m->cknown, did) != 0) return m->oom = true;
        return zinfo_note_bad(zinfo_by_id(m->x, did), m->x->drv->errmsg(m->x->conn)) ? 0 : (m->oom = true);
    }
    if (strcasecmp(vn, m->x->map_view) == 0) {
        if (push_id(&m->mine, &m->nmine, &m->cmine, did) != 0) return m->oom = true;
        if (push_id(&m->known, &m->nknown, &m->cknown, did) != 0) return m->oom = true;
    } else if (m->x->io && view_uses_shared_source(m->x->io, vn)) {
        if (push_id(&m->known, &m->nknown, &m->cknown, did) != 0) return m->oom = true;
    } else if (m->x->io) {
        m->unk_rows++;
        bool seen = false;
        for (size_t i = 0; i < m->nunk; i++)
            if (strcasecmp(m->unk[i], vn) == 0) seen = true;
        if (!seen && m->nunk < 3) clean_reason(vn, m->unk[m->nunk++], sizeof(m->unk[0]));
    }
    return 0;
}

/* Drop the zones of x->zones[] the mapping does not give to x->map_view.  0, or an EXIT_* status. */
static int apply_mapping(ctx_t *x, const db_schema_info_t *si) {
    if (!x->map_view || !si->has_domain_views || x->nz == 0) return 0;
    mapctx_t m;
    memset(&m, 0, sizeof(m));
    m.x = x;
    const int64_t *one = x->only_name ? &x->zones[0].id : NULL;      /* a one-zone list has the zone alone */
    int rc = x->drv->scan_domain_views(x->conn, one, map_cb, &m);
    int ret = 0;
    if (rc != 0) {
        ret = m.oom ? EXIT_ERROR : db_err(x, rc, "reading karidns_domain_views");
        if (m.oom) lg(LOG_ERR, "out of memory");
    } else {
        /* zones whose rows only name views that do not use this source are served by no view: say which (once per
         * batch, like the rows below; stream mode only, a dump does not know the other views) */
        size_t norphan = 0;
        char orphan[3][DNS_NAME_TEXT_SIZE];
        for (size_t i = 0; x->io && !x->map_logged && i < x->nz; i++) {
            int64_t id = x->zones[i].id;
            if (!(m.nany && bsearch(&id, m.any, m.nany, sizeof(int64_t), cmp_i64)) ||
                (m.nknown && bsearch(&id, m.known, m.nknown, sizeof(int64_t), cmp_i64)))
                continue;
            if (norphan < 3) clean_reason(x->zones[i].name ? x->zones[i].name : "?", orphan[norphan], sizeof(orphan[0]));
            norphan++;
        }
        size_t keep = 0;
        for (size_t i = 0; i < x->nz; i++) {
            int64_t id = x->zones[i].id;
            bool has_row = m.nany && bsearch(&id, m.any, m.nany, sizeof(int64_t), cmp_i64) != NULL;
            bool mine = m.nmine && bsearch(&id, m.mine, m.nmine, sizeof(int64_t), cmp_i64) != NULL;
            if (!has_row || mine) {
                if (keep != i) x->zones[keep] = x->zones[i];
                keep++;
            } else {
                free(x->zones[i].name);
                free(x->zones[i].type);
                free(x->zones[i].master);
                free(x->zones[i].canon);
                free(x->zones[i].bad);
            }
        }
        x->nz = keep;
        if (m.nunk && !x->map_logged) {
            x->map_logged = true;
            lg(LOG_WARNING, "karidns_domain_views: %lu row(s) name view(s) that do not use this database as their source (%s%s); "
                            "those rows are ignored, and a zone that only they map is served by no view",
               m.unk_rows, m.unk[0], m.nunk > 1 ? ", ..." : "");
            if (norphan)
                lg(LOG_WARNING, "karidns_domain_views: %zu zone(s) are mapped only to views that do not use this database as "
                                "their source and are served by no view: %s%s%s%s%s%s",
                   norphan, orphan[0], norphan > 1 ? ", " : "", norphan > 1 ? orphan[1] : "", norphan > 2 ? ", " : "",
                   norphan > 2 ? orphan[2] : "", norphan > 3 ? ", ..." : "");
        }
    }
    free(m.any);
    free(m.mine);
    free(m.known);
    return ret;
}

/* One source (one view): open, read the lists, then the records, writing the zones.  whole: the dump of a file,
 * with HELLO / BATCH_BEGIN before the first zone and BATCH_END after the last; otherwise (stream mode) the caller
 * owns the batch and calls this once per view.  Returns an exit status. */
/* D1a, a summary fetch (FETCH_REQ mode 1): what the Backend's zone directory keeps of a zone that is not in memory, without reading its
 * records: the serial and the SOA timers from the domains row, the kind, and whether the zone is presigned (metadata PRESIGNED=1).  Sent as
 * ZONE_BEGIN with the summary flag (rr_count 0, a zero digest) and ZONE_END, with the apex (tags 15..21) and the NOTIFY addresses of the name servers
 * outside the zone (tag 22, design 7) when apex_gather() made one.  The settings text is not sent (the Backend keeps the zone's own).  0, or an EXIT_*
 * status with the reason in x->errtext. */
static int fetch_summary(ctx_t *x, const db_schema_info_t *si) {
    const zinfo_t *zi = &x->zones[0];
    if (!zi->canon) {
        snprintf(x->errtext, sizeof(x->errtext), "the zone name cannot be written as a canonical name");
        x->verdict = true;
        return EXIT_ERROR;
    }
    const char *tr = zone_type_reason(zi->type);
    if (tr) {
        snprintf(x->errtext, sizeof(x->errtext), "%s", tr);
        x->verdict = true;
        return EXIT_ERROR;
    }
    if (!zi->has_serial) {
        snprintf(x->errtext, sizeof(x->errtext), "the SOA of the zone is missing or has no valid serial");
        x->verdict = true;
        return EXIT_ERROR;
    }
    if (zinfo_is_producer(zi)) {                          /* 0.8 A10: the serial the body of the catalog will have */
        lprod_t lp;
        int pst = producer_read(x, zi, false, &lp);
        if (pst != 0) return pst;
        if (!lp.cat) {
            snprintf(x->errtext, sizeof(x->errtext), "%s", lp.err ? lp.err : "the catalog cannot be made");
            x->verdict = true;
            free(lp.err);
            return EXIT_ERROR;
        }
        bool changed;
        producer_serial(x, zi, lp.cat, &x->zones[0].serial, &changed);
        pdns_catalog_free(lp.cat);
        free(lp.err);
    }
    x->zones[0].summary = true;                           /* (what apex_gather() looks for) */
    int arc = apex_gather(x);
    if (arc != 0) return arc;
    /* round 3 loader#2: the zone is refused as its body is (zone_refusal(): the metadata through pdns_zone_finish(), e.g. ENABLE-LUA-RECORDS=1, cryptokeys without PRESIGNED=1, an unknown or
     * unusable profile), read in this snapshot as the body reads them; before, the summary went out and the Backend kept the apex of a zone whose every body fetch failed */
    int rc = x->drv->zones_with_keys_in ? x->drv->zones_with_keys_in(x->conn, &zi->id, 1, key_cb, x) : x->drv->zones_with_keys(x->conn, key_cb, x);
    if (rc == 0) qsort(x->keys, x->nk, sizeof(int64_t), cmp_i64);
    if (rc != 0 || x->oom) return x->oom ? (lg(LOG_ERR, "out of memory"), EXIT_ERROR) : db_err(x, rc, "reading metadata");
    x->prof_oom = false;
    if (si->has_profiles && x->drv->scan_profiles && (rc = x->drv->scan_profiles(x->conn, prof_cb, x)) != 0)
        return x->prof_oom ? (x->oom = true, lg(LOG_ERR, "out of memory"), EXIT_ERROR) : db_err(x, rc, "reading karidns_profiles");      /* (as the batch path says it) */
    mset_t m;
    memset(&m, 0, sizeof(m));
    rc = x->drv->scan_metadata(x->conn, &zi->id, meta_cb, &m);
    if (rc != 0) {
        bool oom = m.oom;
        mset_free(&m);
        return oom ? (x->oom = true, EXIT_ERROR) : db_err(x, rc, "reading metadata");
    }
    pdns_zone_t *z = pdns_zone_new(zi->name, &x->opts);
    if (!z) {
        mset_free(&m);
        x->oom = true;
        return EXIT_ERROR;
    }
    pdns_zone_set_summary(z, zi->serial, zi->has_timers, zi->t_refresh, zi->t_retry, zi->t_expire);
    for (size_t i = 0; !z->failed && i < m.n; i++) {
        db_meta_row_t row = { zi->id, m.v[i].kind, m.v[i].content, NULL };      /* (a read of one zone: no row is bad, the read fails) */
        pdns_zone_add_meta(z, &row);
    }
    mset_free(&m);
    const struct lprof *pf;
    char pwhy[200];
    const char *why = zone_refusal(x, zi, z, KDB_ZK_PRIMARY, &pf, pwhy, sizeof(pwhy));
    if (why) {
        snprintf(x->errtext, sizeof(x->errtext), "%s", why);
        x->verdict = true;
        pdns_zone_free(z);
        return EXIT_ERROR;
    }
    const bool presigned = (z->flags & PDNS_F_PRESIGNED) != 0;      /* (the rule of the zone body, build_settings(): the first PRESIGNED row) */
    pdns_zone_free(z);
    uint8_t zero[KDB_DIGEST_LEN];
    memset(zero, 0, sizeof(zero));
    if (kdb_enc_begin(&x->enc, KDB_T_ZONE_BEGIN) != 0 || kdb_enc_u16(&x->enc, 1, x->view) != 0 || kdb_enc_name(&x->enc, 2, zi->canon) != 0 ||
        kdb_enc_i64(&x->enc, 3, zi->id) != 0 || kdb_enc_u8(&x->enc, 4, KDB_ZK_PRIMARY) != 0 || kdb_enc_u32(&x->enc, 5, zi->serial) != 0 ||
        kdb_enc_u32(&x->enc, 6, KDB_ZF_SUMMARY | (presigned ? KDB_ZF_PRESIGNED : 0)) != 0 || kdb_enc_u64(&x->enc, 7, 0) != 0 ||
        kdb_enc_bytes(&x->enc, 8, zero, sizeof(zero)) != 0 || kdb_enc_u64(&x->enc, 11, x->fetch_req) != 0 ||
        (zi->has_timers && (kdb_enc_u32(&x->enc, 12, zi->t_refresh) != 0 || kdb_enc_u32(&x->enc, 13, zi->t_retry) != 0 ||
                            kdb_enc_u32(&x->enc, 14, zi->t_expire) != 0)) ||
        (zi->has_timers && zi->apex &&                    /* (tags 15..22: the same encoder as the summaries of a batch, so the NOTIFY addresses go too) */
         kdb_enc_apex(&x->enc, zi->apex->data, lapex_rname(zi->apex), zi->apex->minimum, zi->apex->soa_ttl, zi->apex->ns_ttl, lapex_ns(zi->apex),
                      lapex_glue(zi->apex), zi->apex->glue_len, lapex_naddr(zi->apex), zi->apex->naddr_len) != 0) ||
        kdb_enc_end(&x->enc) != 0)
        goto write_failed;
    fw_lock(x);                                           /* (D1a: ZONE_BEGIN and ZONE_END go out together) */
    if (send_enc(x) != 0) {
        fw_unlock(x);
        goto write_failed;
    }
    if (kdb_enc_begin(&x->enc, KDB_T_ZONE_END) != 0 || kdb_enc_u64(&x->enc, 1, 0) != 0 || kdb_enc_end(&x->enc) != 0 || send_enc(x) != 0) {
        fw_unlock(x);
        goto write_failed;
    }
    fw_unlock(x);
    x->n_zones++;
    return 0;
write_failed:
    x->io_error = true;
    return EXIT_ERROR;
}

/* 0.6.2, the kept connection of a fetch worker (ctx_t keep): the identity of a source (false when it does not fit: such a source is not kept),
 * the file a SQLite3 source names now, and the end of a kept connection */
static bool keep_key_of(const db_source_t *src, char *out, size_t n) {
    int l = snprintf(out, n, "%s\n%s\n%s\n%s\n%u", src->driver ? src->driver : "", src->database_file ? src->database_file : "",
                     src->conninfo_file ? src->conninfo_file : "", src->schema ? src->schema : "", src->busy_timeout_ms);
    return l >= 0 && (size_t)l < n;
}

static bool keep_file_id(const db_source_t *src, dev_t *dev, ino_t *ino) {
    struct stat sb;
    *dev = 0;
    *ino = 0;
    if (!src->database_file) return true;                 /* (PostgreSQL: a connection that went bad fails its first statement) */
    if (stat(src->database_file, &sb) != 0) return false;
    *dev = sb.st_dev;
    *ino = sb.st_ino;
    return true;
}

static void keep_drop(ctx_t *x) {
    if (x->keep) x->keep_drv->close(x->keep);
    x->keep = NULL;
    x->keep_drv = NULL;
}

/* x->conn for one reading: the kept connection when it is for this source and file, else a new one.  0, or the exit status of a failed open. */
static int conn_for(ctx_t *x, const db_source_t *src, bool *reused, dev_t *dev, ino_t *ino) {
    char err[DB_ERRLEN], key[sizeof(x->keep_key)];
    *reused = false;
    if (x->keep) {
        if (x->keep_drv == x->drv && keep_key_of(src, key, sizeof(key)) && strcmp(key, x->keep_key) == 0 && keep_file_id(src, dev, ino) &&
            *dev == x->keep_dev && *ino == x->keep_ino) {
            x->conn = x->keep;
            if (x->drv->set_bad_rows) x->drv->set_bad_rows(x->conn, src->bad_rows);
            x->keep = NULL;
            x->keep_drv = NULL;
            *reused = true;
            lgd(2, "%s: the connection of the last reading is used again", src->database_file ? "database file" : "database");
            return 0;
        }
        keep_drop(x);                                     /* another source, or the file was replaced: the new one is opened */
    }
    if (x->fetch) (void)keep_file_id(src, dev, ino);   /* (looked at before the open: a file replaced after it differs at the next look) */
    int rc = x->drv->open(&x->conn, src, err, sizeof(err));
    if (rc != 0) {
        x->conn = NULL;
        lg_db_err("", err);
        clean_reason(err, x->errtext, sizeof(x->errtext));
        return rc == DB_ERR_RETRY ? EXIT_RETRY : EXIT_ERROR;
    }
    /* (the file names only: never the content of the conninfo file) */
    lgd(1, "connected: driver %s, %s %s%s%s", x->drv->name, src->database_file ? "database file" : "conninfo file",
        src->database_file ? src->database_file : src->conninfo_file ? src->conninfo_file : "(libpq defaults)", src->schema ? ", schema " : "",
        src->schema ? src->schema : "");
    return 0;
}

#define FETCH_SCHEMA_RECHECK_MS 5000

/* ------------------------------------------------------------------------------------------------------------- */
/* 0.7 WP7a: the store protocol (store design 5): the loader keeps no table of the zones                          */
/* ------------------------------------------------------------------------------------------------------------- */
/* Negotiated by the CONFIG (store_proto): no INVENTORY.  Per view the loader holds a cursor of the change log and the identity of the database it
 * belongs to (vstate_t seq / ident; the Backend keeps them in its store and sends them in CONFIG at the first load).  A load is
 *   - a drain: pages of the change log after the cursor (changes_page), each distinct domain looked up by id (one statement) and sent as a CHANGES
 *     entry (upsert / delete); or
 *   - a pass: MANIFEST_BEGIN, pages of every domain of the source in id order (manifest_page), MANIFEST_END, and then a drain from the cursor taken
 *     before the pass.  A pass is made when there is no usable cursor (first fill, `reload -force`), when the change log has a gap, and when the identity
 *     of the database differs.
 * Bodies are not sent: the Backend asks for the ones it lacks with FETCH_REQ on the fetch stream (a worker of the pool converts the zone as always).
 * What is in memory: a page (ST_PAGE rows), the message being built, one looked up row; nothing grows with the number of zones.  A source without
 * karidns_zone_state (a plain PowerDNS schema, decision D3), or without a usable karidns_changes (its stamps never move), is listed from the zone list at
 * every change (ST_PLAIN, st_emit_listed(): the zone table of the legacy loader, unsuited above 100,000 zones) with serials instead of stamps.  NOTIFY targets: a stored zone's NS set is in its image; the addresses of out-of-zone targets are looked up by
 * the Backend, and the loader finds them only for the summary of ONE zone when it is asked for one (apex_gather() with a FETCH_REQ mode 1), by query. */
#define ST_PAGE 2048u                    /* rows of a manifest page / log rows of a changes page, and the most entries of one MANIFEST / CHANGES message */
/* A MANIFEST or CHANGES message is ended (and the next one begun) once its body passes this many octets: an entry is at most about 1.1 KB (a name of up to
 * DNS_NAME_TEXT_SIZE octets written with \DDD escapes, and 59 octets more), so the body stays under KDB_MAX_BODY, which kdb_enc_end() enforces.  Neither the
 * row count of a page (a page of long names) nor anything else bounds a message by itself: the signer-wait entries of a start are not a page at all. */
#define ST_MSG_BYTES (900u * 1024u)
_Static_assert(ST_MSG_BYTES + KDB_HEADER_LEN + 2 * DNS_NAME_TEXT_SIZE + 128 < KDB_MAX_BODY, "an entry after ST_MSG_BYTES still fits in the message");
_Static_assert(ST_PAGE <= KDB_MANIFEST_PAGE_MAX, "ST_PAGE entries are a message the Backend takes");
#define ST_PLAIN_WARN 100000u
#define ST_PLAIN (-100)                  /* store_view(): the source has no karidns_zone_state or no karidns_changes; the caller lists it */

static bool st_ident_eq(const uint8_t *a, uint8_t al, const uint8_t *b, uint8_t bl) {
    return al == bl && (al == 0 || memcmp(a, b, al) == 0);
}

/* the identity of the database a cursor belongs to: SQLite3 the device and inode of the file, PostgreSQL the schema and the life of the server
 * (server_epoch(): a restart, crash recovery or a failover may give the xids of lost commits out again, below the cursor, where no gap check sees them;
 * review of #424: such a cursor is not followed, the view is listed again).  Opaque to the Backend. */
static void st_ident(const db_source_t *src, const char *epoch, uint8_t out[KDB_IDENT_MAX], uint8_t *len) {
    char t[KDB_IDENT_MAX + 1];
    t[0] = '\0';
    if (src->database_file) {
        struct stat sb;
        if (stat(src->database_file, &sb) == 0) snprintf(t, sizeof(t), "sqlite3:%llx:%llx", (unsigned long long)sb.st_dev, (unsigned long long)sb.st_ino);
    } else {
        snprintf(t, sizeof(t), "postgresql:%.30s:%.16s", src->schema ? src->schema : "", epoch ? epoch : "");
    }
    size_t n = strlen(t);
    memcpy(out, t, n);
    *len = (uint8_t)n;
}

/* the views of a domain that has more of them than a manifest row carries */
typedef struct { const struct lio *io; const char *view; bool mine, shared; } st_views_t;
static int st_views_cb(void *ud, int64_t did, const char *vn) {
    (void)did;
    st_views_t *s = ud;
    if (!vn || strcasecmp(vn, s->view) == 0) s->mine = true;      /* (a name that is no value: it may be this view's, as below) */
    if (vn && s->io && view_uses_shared_source(s->io, vn)) s->shared = true;
    return 0;
}
static void st_views_of(const ctx_t *x, int64_t id, st_views_t *s) {
    *s = (st_views_t){ x->io, x->map_view, false, false };
    int rc = x->drv->scan_domain_views(x->conn, &id, st_views_cb, s);
    if (rc != 0 && x->drv->begin_snapshot(x->conn) == 0) {      /* (PostgreSQL: a scan needs a snapshot, a page has none) */
        rc = x->drv->scan_domain_views(x->conn, &id, st_views_cb, s);
        (void)x->drv->end_snapshot(x->conn);
    }
    if (rc != 0) s->mine = s->shared = true;             /* (not known: listed, and the read of the body asks again) */
}

/* does the view mapping (karidns_domain_views rows of the domain, apply_mapping() rules) give the domain to this view? */
static bool st_mapped(const ctx_t *x, const db_manifest_row_t *r) {
    if (!x->map_view || (r->nviews == 0 && !r->views_cut) || (r->badw & DB_MB_VIEWS)) return true;      /* (a mapping that cannot be read whole: the zone may be this view's; its body is refused until it is repaired) */
    for (unsigned k = 0; k < r->nviews; k++)
        if (strcasecmp(r->views[k], x->map_view) == 0) return true;
    if (!r->views_cut) return false;
    st_views_t s;
    st_views_of(x, r->id, &s);
    return s.mine;
}

/* ---- a row that has a cell that is no value, in a read of many zones (dns_db_driver.h, bad rows) ----
 * It costs its own zone: the zone is listed as one that is there, without what cannot be read, and the read of its body refuses it with the reason (a verdict: the zone counts in store.zones.rejected and
 * its data of before go on being served).  A zone whose version stamp is no value is listed without one and is read whenever it is listed.  A zone whose name is no value cannot be listed at all:
 * nothing is said of it in a drain, and a pass that meets one deletes nothing (vstate_t.noname). */
#define ST_BAD_NAME_TEXT "the zone keeps the data it has, and no zone is deleted because a listing does not have it, until the name is repaired"
static uint32_t st_text_hash(const char *s) {
    uint32_t h = 2166136261u;
    for (; *s; s++) h = (h ^ (uint8_t)*s) * 16777619u;
    return h;
}
static void st_noname_add(vstate_t *vs, int64_t id) {
    for (unsigned k = 0; k < vs->n_noname; k++)
        if (vs->noname[k] == id) return;
    if (vs->n_noname < VS_NONAME_MAX) vs->noname[vs->n_noname++] = id;
    else vs->noname_more = true;
}
/* said once for a zone and a reason, not at every load */
static void st_bad_note(ctx_t *x, int64_t id, unsigned badw, const char *bad) {
    vstate_t *vs = &x->io->vst[x->vslot];
    const uint32_t h = st_text_hash(bad);
    unsigned k = 0;
    while (k < vs->n_bad_said && vs->bad_said[k].id != id) k++;
    if (k < vs->n_bad_said) vs->bad_said[k].seen = true;
    if (k < vs->n_bad_said && vs->bad_said[k].h == h) return;
    const char *vn = x->io->vnames[x->vslot];
    if (k == VS_BAD_MAX) {
        if (!x->st.bad_more) lg(LOG_ERR, "view '%s': more than %u zones have a cell that is no value, for example: %s", vn, VS_BAD_MAX, bad);
        x->st.bad_more = true;
        return;
    }
    if (k == vs->n_bad_said) vs->n_bad_said++;
    vs->bad_said[k].id = id;
    vs->bad_said[k].h = h;
    vs->bad_said[k].seen = true;
    lg(LOG_ERR, "view '%s': %s (domains.id %lld): %s", vn, bad, (long long)id,
       (badw & DB_MB_NAME) ? ST_BAD_NAME_TEXT : (badw & (DB_MB_TYPE | DB_MB_VIEWS)) ? "the zone is refused until it is repaired, its data of before are served" :
       "the zone has no version stamp until the row is repaired: it is read whenever the zones are listed");
}
/* a listing of every zone begins; and it is over: the zones that it did not meet are gone, their places are free */
static void st_bad_sweep(vstate_t *vs, bool begin) {
    unsigned w = 0;
    for (unsigned k = 0; k < vs->n_bad_said; k++) {
        if (!begin && !vs->bad_said[k].seen) continue;
        if (begin) vs->bad_said[k].seen = false;
        vs->bad_said[w++] = vs->bad_said[k];
    }
    vs->n_bad_said = w;
}
/* the rows of the zone are values (again), or it is gone: a later bad one is said again */
static void st_bad_gone(vstate_t *vs, int64_t id) {
    for (unsigned k = 0; k < vs->n_bad_said; k++)
        if (vs->bad_said[k].id == id) {
            vs->bad_said[k] = vs->bad_said[--vs->n_bad_said];
            return;
        }
}
/* The kind of a zone, and why its type cannot be offered (NULL: it can).  A type that is no value is offered: by what can be read of it, else as a primary; the read of the body refuses it. */
static const char *st_type(const char *type, unsigned badw, uint8_t *kind) {
    const char *why = zone_type_reason(type);
    *kind = why ? KDB_ZK_PRIMARY : zone_sec_kind(type);
    return (badw & DB_MB_TYPE) ? NULL : why;
}

/* the zones the signer keeps (signer-wait): sorted by domain id.  gen, at: the version that waits (gen 0: a source without stamps) */
static int sigw_add(struct lio *io, vstate_t *vs, int64_t id, const char *name, uint64_t gen, uint64_t at) {
    size_t lo = 0, hi = vs->nsigw;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (vs->sigw[mid].id < id) lo = mid + 1;
        else hi = mid;
    }
    if (lo < vs->nsigw && vs->sigw[lo].id == id) {
        if (vs->sigw[lo].name) {
            struct sigw *const g = &vs->sigw[lo];
            if (!g->gen) {                                       /* (was_forget()) */
                g->gen = g->old_gen = gen;
                g->at = g->old_at = at;
            }
            return 0;
        }
        char *nm = strdup(name ? name : "?");                    /* (an entry that was let go and is held again: it begins to wait anew) */
        if (!nm) return -1;
        vs->sigw[lo].name = nm;
        sigw_begin(vs, &vs->sigw[lo], gen, at);
        vs->sigw_dead--;
        io->status_dirty = true;
        return 0;
    }
    struct sigw *n = realloc(vs->sigw, (vs->nsigw + 1) * sizeof(*n));
    char *nm = strdup(name ? name : "?");
    if (!n || !nm) {
        if (n) vs->sigw = n;
        free(nm);
        return -1;
    }
    vs->sigw = n;
    memmove(&n[lo + 1], &n[lo], (vs->nsigw - lo) * sizeof(*n));
    n[lo].id = id;
    n[lo].name = nm;
    sigw_begin(vs, &n[lo], gen, at);
    vs->nsigw++;
    io->status_dirty = true;
    return 0;
}

/* the zone is held by the pass being made (vs->sigw_pass): it is on the list and stays there (sigw_add() first) */
static int sigw_hold(struct lio *io, vstate_t *vs, int64_t id, const char *name, uint64_t gen, uint64_t at) {
    if (sigw_add(io, vs, id, name, gen, at) != 0) return -1;
    size_t lo = 0, hi = vs->nsigw;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (vs->sigw[mid].id < id) lo = mid + 1;
        else hi = mid;
    }
    if (lo < vs->nsigw && vs->sigw[lo].id == id && vs->sigw[lo].name) vs->sigw[lo].mark = vs->sigw_pass;
    return 0;
}

static void sigw_del(struct lio *io, vstate_t *vs, int64_t id) {
    if (!vs->nsigw) return;
    size_t lo = 0, hi = vs->nsigw;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (vs->sigw[mid].id < id) lo = mid + 1;
        else hi = mid;
    }
    if (lo >= vs->nsigw || vs->sigw[lo].id != id || !vs->sigw[lo].name) return;
    was_put(io, vs, &vs->sigw[lo]);
    free(vs->sigw[lo].name);
    vs->sigw[lo].name = NULL;                               /* (marked, not moved out: the tail stays where it is; the list is compacted when half of it is dead, or by the next reader) */
    vs->sigw_dead++;
    io->status_dirty = true;
    if (vs->sigw_dead * 2 > vs->nsigw) sigw_clean(vs);
}

/* Which of the ids (any order) have the metadata X-KARIDNS-SIGNER=1: yes[k].  As zones_are_signers() (one query per DB_IN_MAX ids where the driver has
 * scan_metadata_in).  own_snap: the caller holds no snapshot (the store protocol reads page by page, store_view()): the scans are made in one of their own, as the
 * driver wants them (PostgreSQL scans are cursors, which need a transaction; without one every scan failed and every zone of the signer was sent at once).
 * 0, or the error of the read (then no id is one; x->conn has the message), or SIGW_OOM (out of memory). */
static int ids_are_signers(const ctx_t *x, const int64_t *ids, size_t n, bool *yes, bool own_snap) {
    const db_driver_t *drv = x->drv;
    idset_t s = {0};
    int rc = 0;
    memset(yes, 0, n * sizeof(*yes));
    if (n == 0) return 0;
    if (own_snap && (rc = drv->begin_snapshot(x->conn)) != 0) return rc;
    if (drv->scan_metadata_in) {
        for (size_t pos = 0; pos < n && rc == 0 && !s.oom; pos += DB_IN_MAX)
            rc = drv->scan_metadata_in(x->conn, ids + pos, n - pos > DB_IN_MAX ? DB_IN_MAX : n - pos, signer_ids_cb, &s);
    } else {
        for (size_t k = 0; k < n && rc == 0 && !s.oom; k++) rc = drv->scan_metadata(x->conn, &ids[k], signer_ids_cb, &s);
    }
    if (own_snap) {
        int ec = drv->end_snapshot(x->conn);
        if (rc == 0) rc = ec;
    }
    if (rc == 0 && !s.oom) {
        if (s.n > 1) qsort(s.v, s.n, sizeof(*s.v), cmp_i64);   /* (R2 loader#2: ids may be unsorted or span DB_IN_MAX chunks, so s.v must be sorted before bsearch) */
        for (size_t k = 0; k < n; k++) {
            size_t lo = 0, hi = s.n;
            while (lo < hi) {
                size_t mid = lo + (hi - lo) / 2;
                if (s.v[mid] < ids[k]) lo = mid + 1;
                else hi = mid;
            }
            yes[k] = lo < s.n && s.v[lo] == ids[k];
        }
    }
    free(s.v);
    if (s.oom) return SIGW_OOM;                               /* (R2 loader#1: distinct from driver error -1; signer_ids_cb() stopped on OOM) */
    return rc == DB_STOPPED ? 0 : rc;
}

/* ---- messages ---- */
static int st_man_open(ctx_t *x) {
    if (x->st.msg_open) return 0;
    if (kdb_enc_begin(&x->enc, KDB_T_MANIFEST) != 0 || kdb_enc_u64(&x->enc, 1, x->batch_id) != 0 || kdb_enc_u16(&x->enc, 2, x->view) != 0 ||
        kdb_enc_u32(&x->enc, 3, x->st.page) != 0)
        return -1;
    x->st.msg_open = true;
    x->st.msg_n = 0;
    return 0;
}

/* the encoder refused to end a message (a body over the limit of its type): said here, as nothing was written and errno says nothing.  The load ends as after a
 * failed write (io_error: the message is half made, the stream cannot go on). */
static void st_enc_refused(ctx_t *x, const char *what) {
    lg(LOG_ERR, "internal error: the %s message of view '%s' cannot be encoded (%zu octets, %u entries; the limit is %u octets)", what,
       x->io && x->vslot < x->io->nvn ? x->io->vnames[x->vslot] : "?", x->enc.len, x->st.msg_n, KDB_MAX_BODY);
    x->io_error = true;
}

static int st_man_flush(ctx_t *x) {
    if (!x->st.msg_open) return 0;
    x->st.msg_open = false;
    x->st.page++;
    if (kdb_enc_end(&x->enc) != 0) {
        st_enc_refused(x, "MANIFEST");
        return -1;
    }
    return send_enc(x);
}

/* (round 3, db-store#2) a domain whose id is not above 0 is not sent: the Backend's store names a zone of a source by its id (0 is "no id": a delete by name, or a record
 * that matches any source), and refuses such an entry (kdb_decode()).  Said in the log, the first few times. */
static unsigned g_st_bad_ids;
static void st_skip_note(ctx_t *x, const char *name, const char *why);
static bool st_bad_id(int64_t id, const char *canon) {
    if (id > 0) return false;
    if (++g_st_bad_ids <= 8)
        lg(LOG_WARNING, "zone '%s' is not sent: its domain id %lld is not above 0 (domains.id must be a positive number)", canon ? canon : "(no name)", (long long)id);
    return true;
}

static int st_man_add(ctx_t *x, int64_t id, const char *canon, uint8_t kind, bool stamped, uint64_t gen, uint64_t at, bool has_serial, uint32_t serial, uint8_t eflags) {
    if (st_bad_id(id, canon)) {
        st_skip_note(x, canon, "its domain id is not above 0");           /* (review N2: counted in MANIFEST_END's skipped, and in the line of the pass, like any zone the loader cannot send) */
        return 0;
    }
    if (st_man_open(x) != 0) return -1;
    const uint8_t fl = (uint8_t)((stamped ? KDB_EF_STAMPED : 0) | eflags);          /* (eflags: KDB_EF_HOLD) */
    if (kdb_enc_nest_begin(&x->enc, 4) != 0 || kdb_enc_i64(&x->enc, 1, id) != 0 || kdb_enc_name(&x->enc, 2, canon) != 0 || kdb_enc_u8(&x->enc, 3, kind) != 0 ||
        kdb_enc_u64(&x->enc, 4, gen) != 0 || kdb_enc_u64(&x->enc, 5, at) != 0 || (fl && kdb_enc_u8(&x->enc, 6, fl) != 0) ||
        (has_serial && kdb_enc_u32(&x->enc, 7, serial) != 0) || kdb_enc_nest_end(&x->enc) != 0)
        return -1;
    x->st.entries++;
    x->n_zones++;
    x->n_read++;
    /* (a page of long names is more than one message.)  The write may block while the Backend is slow, and st_man_cb() calls this inside the driver's row callback of
     * manifest_page(): the statement of the page (SQLite3: its read of the WAL snapshot) stays open that long, as with the loader-threads 1 path, whose commit_zone()
     * writes inside rec_cb().  The page is one short statement; nothing else waits on it. */
    if (++x->st.msg_n >= ST_PAGE || x->enc.len > ST_MSG_BYTES) return st_man_flush(x);
    return 0;
}

static int st_ch_open(ctx_t *x) {
    if (x->st.msg_open) return 0;
    if (send_simple_header(x) != 0) return -1;
    if (kdb_enc_begin(&x->enc, KDB_T_CHANGES) != 0 || kdb_enc_u64(&x->enc, 1, x->batch_id) != 0 || kdb_enc_u16(&x->enc, 2, x->view) != 0) return -1;
    x->st.msg_open = true;
    x->st.msg_n = 0;
    return 0;
}

/* end the open CHANGES message (the cursor and the last flag follow the entries: the tags of a message come in any order).  Only a page with last = 1
 * carries a cursor the Backend may keep. */
static int st_ch_flush(ctx_t *x, uint64_t cursor, bool last) {
    if (!x->st.msg_open && st_ch_open(x) != 0) return -1;
    x->st.msg_open = false;
    const uint32_t noname = x->io && x->io->vst ? x->io->vst[x->vslot].n_noname : 0;
    if (kdb_enc_u64(&x->enc, 3, cursor) != 0 || kdb_enc_u8(&x->enc, 4, last ? 1 : 0) != 0 ||
        (x->st.ident_len && kdb_enc_bytes(&x->enc, 5, x->st.ident, x->st.ident_len) != 0) || (noname && kdb_enc_u32(&x->enc, 7, noname) != 0))
        return -1;
    if (kdb_enc_end(&x->enc) != 0) {
        st_enc_refused(x, "CHANGES");
        return -1;
    }
    x->st.sent_changes = true;
    return send_enc(x);
}

static int st_ch_add(ctx_t *x, int64_t id, uint8_t op, const char *canon, uint8_t kind, bool stamped, uint64_t gen, uint64_t at, uint8_t eflags, bool has_serial,
                     uint32_t serial) {
    if (st_bad_id(id, canon)) return 0;
    if (st_ch_open(x) != 0) return -1;
    uint8_t fl = (uint8_t)((stamped ? KDB_EF_STAMPED : 0) | eflags);          /* (eflags: KDB_EF_FORCE, KDB_EF_HOLD) */
    if (kdb_enc_nest_begin(&x->enc, 6) != 0 || kdb_enc_i64(&x->enc, 1, id) != 0 || kdb_enc_u8(&x->enc, 2, op) != 0 || (canon && kdb_enc_name(&x->enc, 3, canon) != 0) ||
        (op == KDB_CH_UPSERT && kdb_enc_u8(&x->enc, 4, kind) != 0) || (op == KDB_CH_UPSERT && kdb_enc_u64(&x->enc, 5, gen) != 0) ||
        (op == KDB_CH_UPSERT && kdb_enc_u64(&x->enc, 6, at) != 0) || (fl && kdb_enc_u8(&x->enc, 7, fl) != 0) ||
        (has_serial && kdb_enc_u32(&x->enc, 8, serial) != 0) || kdb_enc_nest_end(&x->enc) != 0)
        return -1;
    if (op == KDB_CH_UPSERT) {
        x->n_zones++;
        x->n_read++;
        if (sv_rename(x->io, &x->io->vst[x->vslot], id, canon) != 0) return -1;
    } else {
        x->n_deleted++;
        sv_gone(x->io, &x->io->vst[x->vslot], id, NULL);
        was_gone(&x->io->vst[x->vslot], id);                 /* (after the sigw_del() of the caller) */
    }
    /* one message has at most ST_PAGE entries and about ST_MSG_BYTES: the entries of the zones that wait for the signer at a start (st_drain()) are as many as there are such
     * zones, not a page of the log.  A message ended here is not the last one (only the last carries a cursor the Backend may keep).  The write may block while the Backend
     * is slow, inside the driver's row callback of a run of ids (st_run_cb(), manifest_page()): that statement stays open meanwhile, as in st_man_add() */
    if (++x->st.msg_n >= ST_PAGE || x->enc.len > ST_MSG_BYTES) return st_ch_flush(x, x->st.ch_cursor, false);
    return 0;
}

static int st_man_begin_msg(ctx_t *x, uint64_t count, uint64_t cursor, bool cursor_valid, uint32_t flags) {
    if (send_simple_header(x) != 0) return -1;
    if (kdb_enc_begin(&x->enc, KDB_T_MANIFEST_BEGIN) != 0 || kdb_enc_u64(&x->enc, 1, x->batch_id) != 0 || kdb_enc_u16(&x->enc, 2, x->view) != 0 ||
        kdb_enc_u64(&x->enc, 3, count) != 0 || kdb_enc_u64(&x->enc, 4, cursor) != 0 || kdb_enc_u8(&x->enc, 5, cursor_valid ? 1 : 0) != 0 ||
        (x->st.ident_len && kdb_enc_bytes(&x->enc, 6, x->st.ident, x->st.ident_len) != 0) || kdb_enc_u32(&x->enc, 7, flags) != 0 || kdb_enc_end(&x->enc) != 0)
        return -1;
    x->st.page = 0;
    x->st.entries = x->st.skipped = x->st.unmapped = x->st.orphans = 0;
    x->st.nskip_names = 0;
    return send_enc(x);
}

static int st_man_end_msg(ctx_t *x, uint64_t cursor, bool cursor_valid, bool complete) {
    if (kdb_enc_begin(&x->enc, KDB_T_MANIFEST_END) != 0 || kdb_enc_u64(&x->enc, 1, x->batch_id) != 0 || kdb_enc_u16(&x->enc, 2, x->view) != 0 ||
        kdb_enc_u64(&x->enc, 3, x->st.entries) != 0 || kdb_enc_u64(&x->enc, 4, x->st.skipped) != 0 || kdb_enc_u64(&x->enc, 5, cursor) != 0 ||
        kdb_enc_u8(&x->enc, 6, cursor_valid ? 1 : 0) != 0 || (x->st.ident_len && kdb_enc_bytes(&x->enc, 7, x->st.ident, x->st.ident_len) != 0) ||
        kdb_enc_u8(&x->enc, 8, complete ? 1 : 0) != 0 || (x->st.noname && kdb_enc_u32(&x->enc, 9, x->st.noname < KDB_NONAME_MAX ? x->st.noname : KDB_NONAME_MAX) != 0) || kdb_enc_end(&x->enc) != 0)
        return -1;
    return send_enc(x);
}

/* what is said at the end of a pass: the zones the loader cannot send (and why), the zones no view serves */
static void st_skip_note(ctx_t *x, const char *name, const char *why) {
    x->st.skipped++;
    if (x->st.nskip_names < 3) {
        char shown[100];
        clean_reason(name, shown, sizeof(shown));
        snprintf(x->st.skip_names[x->st.nskip_names++], sizeof(x->st.skip_names[0]), "%s (%s)", shown, why);
    }
}

static void st_pass_log(ctx_t *x) {
    const char *vn = x->io->vnames[x->vslot];
    if (x->st.skipped)
        lg(LOG_WARNING, "view '%s': %llu zone(s) are not offered to the Backend (a type, a name or an id the loader cannot send), for example %s%s%s%s%s", vn,
           (unsigned long long)x->st.skipped, x->st.skip_names[0], x->st.nskip_names > 1 ? ", " : "", x->st.nskip_names > 1 ? x->st.skip_names[1] : "",
           x->st.nskip_names > 2 ? ", " : "", x->st.nskip_names > 2 ? x->st.skip_names[2] : "");
    if (x->st.orphans)
        lg(LOG_WARNING, "karidns_domain_views: %llu zone(s) are mapped only to views that do not use this database as their source and are served by no view",
           (unsigned long long)x->st.orphans);
}

/* ---- a pass ---- */
static int st_pend_add(ctx_t *x, int64_t id, const char *name, const char *canon, uint8_t kind, bool has_state, uint64_t gen, uint64_t at, bool listed, bool pass);
static int st_pend_flush(ctx_t *x);
static void st_pend_clear(ctx_t *x);
static int st_late_add(ctx_t *x, int64_t id, bool force);
static int st_late_flush(ctx_t *x, bool pass);
static bool st_put_off(const ctx_t *x, int64_t id, bool has_state, bool listed);
static int st_man_cb(void *ud, const db_manifest_row_t *r) {
    ctx_t *x = ud;
    if (g_stop) return 1;
    if (!st_mapped(x, r)) {
        x->st.unmapped++;
        if (x->io) {                                    /* a zone whose rows name only views of other sources is served by no view */
            bool other = false;
            for (unsigned k = 0; k < r->nviews && !other; k++) other = view_uses_shared_source(x->io, r->views[k]);
            if (!other && r->views_cut) {
                st_views_t s;
                st_views_of(x, r->id, &s);
                other = s.shared;
            }
            if (!other) x->st.orphans++;
        }
        return 0;
    }
    vstate_t *vs = &x->io->vst[x->vslot];
    if (r->badw) st_bad_note(x, r->id, r->badw, r->bad);
    else if (vs->n_bad_said) st_bad_gone(vs, r->id);
    if (r->badw & DB_MB_NAME) {                         /* (it is there, and cannot be listed: the pass is not complete, st_pass()) */
        char t[40];
        snprintf(t, sizeof(t), "domains.id %lld", (long long)r->id);
        st_skip_note(x, t, "its name is no value");
        x->st.noname++;
        st_noname_add(vs, r->id);
        return 0;
    }
    char canon[DNS_NAME_TEXT_SIZE];
    uint8_t kind;
    const char *why = st_type(r->type, r->badw, &kind);
    if (why) {
        st_skip_note(x, r->name, why);
        return 0;
    }
    if (!pdns_canonical_zone_name(r->name, canon)) {
        st_skip_note(x, r->name, "not a valid domain name");
        return 0;
    }
    if (kind == KDB_ZK_PRIMARY && r->type && strcasecmp(r->type, "PRODUCER") == 0) {      /* 0.8 A10: its entry follows the page (st_late_flush()) */
        if (st_late_add(x, r->id, false) != 0) {
            x->st.fail = true;
            return 1;
        }
        return 0;
    }
    const bool held = idset_has(x->st.w, r->id);              /* (0.7 signer-wait: a pass of a start or of an auto batch holds the zones that wait for the signer, store_view()) */
    if (!held && x->st.w_read && st_put_off(x, r->id, r->has_state, sigw_has(vs, r->id))) {      /* (the signer's state is read again for it after the page: st_pend_flush()) */
        if (st_pend_add(x, r->id, r->name, canon, kind, r->has_state, r->stamp_gen, r->stamp_time, sigw_has(vs, r->id), true) != 0) {
            x->st.fail = true;
            return 1;
        }
        return 0;
    }
    if ((held && sigw_hold(x->io, vs, r->id, r->name, r->has_state ? r->stamp_gen : 0, r->has_state ? r->stamp_time : 0) != 0) ||
        st_man_add(x, r->id, canon, kind, r->has_state, r->stamp_gen, r->stamp_time, false, 0, held ? KDB_EF_HOLD : 0) != 0) {
        x->st.fail = true;
        return 1;
    }
    return 0;
}

/* The pass over every domain: MANIFEST_BEGIN .. MANIFEST_END.  The cursor was taken before (cursor_valid: the source has a change log).  0, or an EXIT_* status;
 * after an error, and when a domain has a name that is no value, the pass is ended with complete = 0 (no sweep). */
static int st_pass(ctx_t *x, uint64_t cursor, bool cursor_valid) {
    uint64_t count = 0;
    if (x->drv->count_domains && x->drv->count_domains(x->conn, x->map_view, &count) != 0) count = 0;     /* (an estimate: a failure is not worth an error) */
    if (st_man_begin_msg(x, count, cursor, cursor_valid, 0) != 0) {
        x->io_error = true;
        return EXIT_ERROR;
    }
    int status = EXIT_OK;
    int64_t after = 0;
    x->st.fail = false;
    x->st.noname = 0;
    x->io->vst[x->vslot].n_noname = 0;
    x->io->vst[x->vslot].noname_owed = x->io->vst[x->vslot].noname_more = false;
    st_bad_sweep(&x->io->vst[x->vslot], true);
    for (;;) {
        int64_t last = after;
        unsigned nrows = 0;
        int rc = x->drv->manifest_page(x->conn, after, ST_PAGE, st_man_cb, x, &last, &nrows);
        if (g_stop || x->io_error) {                       /* (a message that st_man_add() ended could not be written) */
            status = EXIT_ERROR;
            break;
        }
        if (x->st.fail || x->enc.err) {
            lg(LOG_ERR, "out of memory");
            x->oom = true;
            status = EXIT_ERROR;
            break;
        }
        if (rc != 0 && rc != DB_STOPPED) {
            status = db_err(x, rc, "reading the zone list");
            break;
        }
        int pr = st_pend_flush(x);                         /* (the statement of the page is over: the signer's state is read again for the entries put off) */
        if (pr == 0 && x->st.nlate) pr = st_late_flush(x, true);       /* (0.8 A10: the catalogs) */
        if (pr == -2) {
            status = db_err(x, x->st.dberr, "reading the signer's state or the members of a catalog");
            break;
        }
        if (pr != 0 || x->io_error) {
            if (!x->io_error) {
                lg(LOG_ERR, "out of memory");
                x->oom = true;
            }
            status = EXIT_ERROR;
            break;
        }
        if (st_man_flush(x) != 0) {
            x->io_error = true;
            status = EXIT_ERROR;
            break;
        }
        if (x->io->eof || x->io->failed) {
            status = EXIT_ERROR;
            break;
        }
        after = last;
        if (nrows < ST_PAGE) break;
    }
    st_pend_clear(x);
    if (status != EXIT_OK) {
        kdb_enc_reset(&x->enc);
        x->st.msg_open = false;
        if (!x->io_error && !x->io->eof && !x->io->failed && !g_stop && st_man_end_msg(x, cursor, cursor_valid, false) != 0) x->io_error = true;
        return status;
    }
    /* (a domain whose name is no value could not be listed: the Backend must not take it for deleted, nor any other zone, as it cannot tell which one it is) */
    x->io->vst[x->vslot].noname_owed = x->st.noname != 0;
    st_bad_sweep(&x->io->vst[x->vslot], false);
    if (st_man_end_msg(x, cursor, cursor_valid, x->st.noname == 0) != 0) {
        x->io_error = true;
        return EXIT_ERROR;
    }
    lgd(1, "view '%s': manifest pass: %llu zone(s) in %u page(s), %llu not offered, %llu mapped to other views", x->io->vnames[x->vslot],
        (unsigned long long)x->st.entries, x->st.page, (unsigned long long)x->st.skipped, (unsigned long long)x->st.unmapped);
    x->io->vst[x->vslot].prod_primed = true;                 /* (0.8 A10: every catalog of the source was listed, and its members read for the stamp) */
    st_pass_log(x);
    return EXIT_OK;
}

/* ---- a drain ---- */
typedef struct { uint64_t seq, lo, hi; int64_t id; uint8_t op; } st_item_t;
typedef struct { st_item_t *v; size_t n, cap; } st_items_t;

static int st_item_cb(void *ud, const db_change_entry_t *e) {
    st_items_t *it = ud;
    if (it->n >= it->cap) return 1;
    it->v[it->n].seq = e->seq;
    it->v[it->n].lo = e->pos_lo;
    it->v[it->n].hi = e->pos_hi;
    it->v[it->n].id = e->domain_id;
    it->v[it->n].op = e->op == DB_CHANGE_DELETE ? KDB_CH_DELETE : KDB_CH_UPSERT;
    it->n++;
    return 0;
}

/* what an entry needs of a domain's row (the strings are valid during the call that has it) */
typedef struct {
    bool found, mapped, has_type, has_state;
    uint64_t gen, at;
    const char *name, *type;
    unsigned badw;                    /* db_manifest_row_t */
    const char *bad;
} st_rowinfo_t;

/* one domain, read by its id: the page of the manifest that starts after id - 1 and has one row */
typedef struct {
    const ctx_t *x;
    int64_t want;
    bool found, mapped, has_type, has_state;
    uint64_t gen, at;
    char name[DB_MANIFEST_NAME_MAX + 1], type[DB_MANIFEST_TYPE_MAX + 1];
    unsigned badw;
    char bad[DB_ERRLEN];
} st_look_t;

static int st_look_cb(void *ud, const db_manifest_row_t *r) {
    st_look_t *l = ud;
    if (r->id != l->want) return 1;                     /* (the next domain: the one asked for is not there) */
    l->found = true;
    l->mapped = st_mapped(l->x, r);
    snprintf(l->name, sizeof(l->name), "%s", r->name);
    l->has_type = r->type != NULL;
    if (r->type) snprintf(l->type, sizeof(l->type), "%s", r->type);
    l->has_state = r->has_state;
    l->gen = r->stamp_gen;
    l->at = r->stamp_time;
    l->badw = r->badw;
    if (r->badw) snprintf(l->bad, sizeof(l->bad), "%s", r->bad);
    return 1;
}

static int st_lookup(ctx_t *x, int64_t id, st_look_t *l) {
    memset(l, 0, sizeof(*l));
    l->x = x;
    l->want = id;
    if (id <= 0) return 0;
    int64_t last = 0;
    unsigned n = 0;
    int rc = x->drv->manifest_page(x->conn, id - 1, 1, st_look_cb, l, &last, &n);
    if (rc == DB_ERR_DATA && x->drv->manifest_in) rc = x->drv->manifest_in(x->conn, &id, 1, st_look_cb, l);      /* (a reader that takes no bad rows: the bad one may be the next domain's, which the page begins with when this one is gone) */
    return rc == DB_STOPPED ? 0 : rc;
}

/* 0.7 signer-wait: the entries that are put off until the signer's state is read again.  The wait set is read in a snapshot of its own (signer_wait_set()) before a pass or a drain
 * reads the zones: a zone written after that read (somebody edits a zone of the signer while the pass runs, or a writer's transaction that began before it commits after it) is not in it,
 * and its entry went out without KDB_EF_HOLD; the Backend read the unsigned version, and the hold that the next drain asked for was refused (the version is the one it has).  So every
 * entry of a load that holds by the wait set (w_read: a start, a pass, a diff that keeps the holds) that the set does not hold, of a zone with a state row (one that was ever written) or on
 * the list of the waiting zones, is put off: after the page, the state of those zones is read in a new snapshot (signer_state_of()), which sees the version the page read or a newer one, and
 * the entry is held when the zone is the signer's and waits now, or is on the list and (an auto batch, whose drain holds every change of the signer's zones) the signer's, or (a start, a diff
 * that keeps the holds) the signer's with no state row (the metadata rule held it, the signer never signed it).  No clock is involved. */
typedef struct st_pend { int64_t id; char *name, *canon; uint8_t kind; bool has_state, listed, pass; uint64_t gen, at; } st_pend_t;

static int st_pend_add(ctx_t *x, int64_t id, const char *name, const char *canon, uint8_t kind, bool has_state, uint64_t gen, uint64_t at, bool listed, bool pass) {
    if (x->st.npend == x->st.cpend) {
        size_t nc = x->st.cpend ? x->st.cpend * 2 : 64;
        st_pend_t *n = realloc(x->st.pend, nc * sizeof(*n));
        if (!n) return -1;
        x->st.pend = n;
        x->st.cpend = nc;
    }
    st_pend_t *p = &x->st.pend[x->st.npend];
    p->name = strdup(name);
    p->canon = strdup(canon);
    if (!p->name || !p->canon) {
        free(p->name);
        free(p->canon);
        return -1;
    }
    p->id = id;
    p->kind = kind;
    p->has_state = has_state;
    p->gen = gen;
    p->at = at;
    p->listed = listed;
    p->pass = pass;
    x->st.npend++;
    return 0;
}

static void st_pend_clear(ctx_t *x) {
    for (size_t i = 0; i < x->st.npend; i++) {
        free(x->st.pend[i].name);
        free(x->st.pend[i].canon);
    }
    x->st.npend = 0;
    x->st.nlate = 0;
}

/* 0.8 A10: a catalog producer's entry is made after the page (its stamp is read from the members, a read that the page's own statement does not allow on the connection) */
static int st_late_add(ctx_t *x, int64_t id, bool force) {
    for (size_t i = 0; i < x->st.nlate; i++)
        if (x->st.late[i].id == id) {
            x->st.late[i].force |= force;
            x->st.late[i].prime = false;                                       /* (a change that comes after st_late_prime() in the same drain: the stamp producers_prime() read is not the members any more, the entry rescans) */
            return 0;
        }
    if (x->st.nlate == x->st.clate) {
        size_t nc = x->st.clate ? x->st.clate * 2 : 8;
        struct st_late *nl = realloc(x->st.late, nc * sizeof(*nl));
        if (!nl) return -1;
        x->st.late = nl;
        x->st.clate = nc;
    }
    x->st.late[x->st.nlate].id = id;
    x->st.late[x->st.nlate].force = force;
    x->st.late[x->st.nlate].prime = false;
    x->st.nlate++;
    return 0;
}

static int st_man_add(ctx_t *x, int64_t id, const char *canon, uint8_t kind, bool stamped, uint64_t gen, uint64_t at, bool has_serial, uint32_t serial, uint8_t eflags);
static int st_ch_add(ctx_t *x, int64_t id, uint8_t op, const char *name, uint8_t kind, bool stamped, uint64_t gen, uint64_t at, uint8_t eflags, bool has_serial, uint32_t serial);

/* H1: the first drain of a process sends an entry for every catalog of the view, with the stamp that producers_prime() read (a non-force upsert: the Backend ignores one whose stamp it has).  A change that
 * was put off (pcent_t.deferred is in memory only) when the loader stopped is not in the change log any more, and nothing else would tell the Backend about it.  0, or -1 (out of memory) */
static int st_late_prime(ctx_t *x) {
    int ret = 0;
    pthread_mutex_lock(&g_pc_lock);
    for (size_t i = 0; ret == 0 && i < g_npc; i++) {
        if (strcmp(g_pc[i].vname, x_vname(x)) != 0) continue;
        if ((ret = st_late_add(x, g_pc[i].id, false)) != 0) break;
        for (size_t k = 0; k < x->st.nlate; k++)
            if (x->st.late[k].id == g_pc[i].id) x->st.late[k].prime = true;
    }
    pthread_mutex_unlock(&g_pc_lock);
    return ret;
}

/* the entries put off (above) go out: 0, -1 (out of memory / encoder / stream), -2 (a database error: x->st.dberr) */
static int st_pend_flush(ctx_t *x) {
    if (x->st.npend == 0) return 0;
    struct lio *io = x->io;
    vstate_t *vs = &io->vst[x->vslot];
    const size_t n = x->st.npend;
    int64_t *ids = malloc(n * sizeof(*ids));
    bool *sg = malloc(n * 3 * sizeof(*sg));
    int ret = 0;
    if (!ids || !sg) ret = -1;
    for (size_t i = 0; ret == 0 && i < n; i++) ids[i] = x->st.pend[i].id;
    if (ret == 0) {
        const int rc = signer_state_of(x, ids, n, true, sg, sg + n, sg + 2 * n);
        if (rc == SIGW_OOM) ret = -1;
        else if (rc != 0) x->st.dberr = rc, ret = -2;
    }
    const bool auto_b = sigw_auto(x), sw = io->cfg.signer_wait;
    for (size_t i = 0; ret == 0 && i < n; i++) {
        const st_pend_t *p = &x->st.pend[i];
        const bool held = sw && sg[i] && (sg[2 * n + i] || (p->listed && (auto_b || !sg[n + i])));      /* (signer-wait no holds nothing, round 3 loader#1) */
        if (p->pass) {
            if ((held && sigw_hold(io, vs, p->id, p->name, p->has_state ? p->gen : 0, p->has_state ? p->at : 0) != 0) ||
                st_man_add(x, p->id, p->canon, p->kind, p->has_state, p->gen, p->at, false, 0, held ? KDB_EF_HOLD : 0) != 0)
                ret = -1;
        } else {
            if (held && sigw_add(io, vs, p->id, p->name, p->has_state ? p->gen : 0, p->has_state ? p->at : 0) != 0) ret = -1;
            if (!held) sigw_del(io, vs, p->id);
            if (ret == 0 && st_ch_add(x, p->id, KDB_CH_UPSERT, p->canon, p->kind, p->has_state, p->gen, p->at, held ? KDB_EF_HOLD : 0, false, 0) != 0) ret = -1;
        }
    }
    free(ids);
    free(sg);
    st_pend_clear(x);
    return ret;
}

/* The entry of a domain for this view: an upsert when it exists, is mapped here and can be sent; else a delete (with the name when there is one).  `held`:
 * the signer keeps the zone (signer-wait): the upsert carries KDB_EF_HOLD, so the Backend keeps the version it has (a zone it does not have is read as it is, and its answer
 * takes the zone off the list again: ZONE_RESULT with the source id), and the zone goes on the list of the zones that wait (named as the database names it, as plan_diff() does).
 * 0, or -1 (out of memory / encoder). */
static int st_emit_row(ctx_t *x, int64_t id, const st_rowinfo_t *r, bool held, bool force) {
    struct lio *io = x->io;
    vstate_t *vs = &io->vst[x->vslot];
    char canon[DNS_NAME_TEXT_SIZE];
    if (r->found && r->mapped && r->badw) st_bad_note(x, id, r->badw, r->bad);
    else if (vs->n_bad_said) st_bad_gone(vs, id);
    if (r->found && r->mapped && (r->badw & DB_MB_NAME)) {
        st_noname_add(vs, id);
        return 0;                                          /* it is there and cannot be named: neither an upsert nor a delete, the Backend keeps what it has; the repair is a change */
    }
    bool have_canon = r->found && pdns_canonical_zone_name(r->name, canon);
    uint8_t kind;
    const char *const type_why = st_type(r->has_type ? r->type : NULL, r->badw, &kind);
    if (r->found && r->mapped && have_canon && !type_why && kind == KDB_ZK_PRIMARY && r->has_type && r->type && strcasecmp(r->type, "PRODUCER") == 0) {
        sigw_del(io, vs, id);
        return st_late_add(x, id, force);                  /* 0.8 A10: the stamp of a catalog is made from its members, after the page (st_late_flush()) */
    }
    pc_forget(x_vname(x), id);                             /* (no catalog producer of this view now: L3) */
    if (r->found && r->mapped && have_canon && !type_why) {
        /* (0.7: a load that holds by the wait set and not by the metadata, a start or a diff that keeps the holds: the entry is put off until the signer's state is read again, st_pend_flush();
         * so is the release of a listed zone, st_sigw_release()) */
        if (!held && !force && x->st.w_read && !sigw_auto(x) && st_put_off(x, id, r->has_state, sigw_has(vs, id)))
            return st_pend_add(x, id, r->name, canon, kind, r->has_state, r->gen, r->at, sigw_has(vs, id), false);
        if (held && !force && sigw_add(io, vs, id, r->name, r->has_state ? r->gen : 0, r->has_state ? r->at : 0) != 0) return -1;
        if (!held || force) sigw_del(io, vs, id);
        return st_ch_add(x, id, KDB_CH_UPSERT, canon, kind, r->has_state, r->gen, r->at,
                         force ? KDB_EF_FORCE : held ? KDB_EF_HOLD : 0, false, 0);
    }
    sigw_del(io, vs, id);
    return st_ch_add(x, id, KDB_CH_DELETE, have_canon ? canon : NULL, 0, false, 0, 0, 0, false, 0);
}

/* 0, -1 (out of memory / encoder), -2 (a database error: x->st.dberr) */
static int st_entry_for(ctx_t *x, int64_t id, bool held, bool force) {
    st_look_t l;
    int rc = st_lookup(x, id, &l);
    if (rc != 0) {
        x->st.dberr = rc;
        return -2;
    }
    st_rowinfo_t ri = { l.found, l.mapped, l.has_type, l.has_state, l.gen, l.at, l.name, l.type, l.badw, l.bad };
    return st_emit_row(x, id, &ri, held, force);
}

/* 0.8 A10: the entries of the catalog producers that the page (or the pass) left: the row of the zone again, the stamp with the member list in it (the digest of the members XOR the generation, the
 * RFC 9432 catalog changes when a member does, and no row of the producer itself does: store design 5.2).  pass: a MANIFEST entry, else a CHANGES upsert.  0, -1 (out of memory / encoder),
 * -2 (a database error: x->st.dberr).
 *
 * The stamp is gen ^ ms from two statements: `gen` of the row of the producer (st_lookup()) and the members (producer_stamp()), which are read in different snapshots when the caller has none open.
 * A member that changes between the two is in the stamp of this entry or of the next one: the change log has its row after the cursor this drain keeps, so the next drain finds the catalog affected
 * again (producers_affected()) and sends the stamp that includes it; the Backend never keeps a stamp that a later drain does not replace when the content moved (H3/L4).
 * prime: the entry of the first drain of a process (st_late_prime()): the member stamp is the one producers_prime() has just read, not a second scan. */
static int st_late_flush(ctx_t *x, bool pass) {
    int ret = 0;
    for (size_t i = 0; ret == 0 && i < x->st.nlate; i++) {
        const int64_t id = x->st.late[i].id;
        const bool force = x->st.late[i].force;
        st_look_t l;
        int rc = st_lookup(x, id, &l);
        if (rc != 0) {
            x->st.dberr = rc;
            ret = -2;
            break;
        }
        char canon[DNS_NAME_TEXT_SIZE];
        if (!l.found || !l.mapped || !pdns_canonical_zone_name(l.name, canon)) {
            pc_forget(x_vname(x), id);
            if (!pass && !x->st.late[i].prime) ret = st_ch_add(x, id, KDB_CH_DELETE, NULL, 0, false, 0, 0, 0, false, 0);      /* (gone, or not this view's any more; the entry of the first drain is for what the view serves: a producer of the source that the view does not read is no entry) */
            continue;
        }
        if (!l.has_type || strcasecmp(l.type, "PRODUCER") != 0) {             /* (it is another kind of zone now: the entry of its own change is its entry) */
            pc_forget(x_vname(x), id);
            continue;
        }
        uint64_t ms = 0;
        bool have_ms = false;
        if (x->st.late[i].prime) {
            pthread_mutex_lock(&g_pc_lock);
            const pcent_t *e = pc_get(x_vname(x), id, NULL, false);
            if (e && e->stamp_ok) {
                ms = e->stamp;
                have_ms = true;
            }
            pthread_mutex_unlock(&g_pc_lock);
        }
        if (!have_ms && (rc = producer_stamp(x, id, l.name, &ms)) != 0) {
            x->st.dberr = rc;
            ret = -2;
            break;
        }
        if (pass) ret = st_man_add(x, id, canon, KDB_ZK_PRIMARY, l.has_state, l.has_state ? l.gen ^ ms : 0, l.at, false, 0, 0);
        else ret = st_ch_add(x, id, KDB_CH_UPSERT, canon, KDB_ZK_PRIMARY, l.has_state, l.has_state ? l.gen ^ ms : 0, l.at, force ? KDB_EF_FORCE : 0, false, 0);
    }
    x->st.nlate = 0;
    return ret;
}

/* A run of changed domains with ids close together (a zone import, a mass re-signing) is read with one statement: the manifest page from the first id of the
 * run, as long as the run is (the rows between are read and dropped). */
typedef struct {
    ctx_t *x;
    const st_item_t *it;
    const bool *held;
    bool *seen;
    size_t n, k;
    int rc;
} st_run_t;

static int st_run_cb(void *ud, const db_manifest_row_t *r) {
    st_run_t *u = ud;
    while (u->k < u->n && u->it[u->k].id < r->id) u->k++;
    if (u->k >= u->n || u->it[u->k].id != r->id) return 0;
    st_rowinfo_t ri = { true, st_mapped(u->x, r), r->type != NULL, r->has_state, r->stamp_gen, r->stamp_time, r->name, r->type, r->badw, r->bad };
    u->seen[u->k] = true;
    if (st_emit_row(u->x, r->id, &ri, u->held[u->k], false) != 0) {
        u->rc = -1;
        return 1;
    }
    return 0;
}

static int cmp_item_id(const void *a, const void *b) {
    int64_t x = ((const st_item_t *)a)->id, y = ((const st_item_t *)b)->id;
    return x < y ? -1 : x > y;
}

/* The zones that waited for the signer: sent now when this is not an auto batch (a reload of everything) or when they are no longer the signer's. */
static int st_sigw_release(ctx_t *x, vstate_t *vs, bool all) {
    sigw_clean(vs);
    if (!vs->nsigw) return 0;
    size_t n = vs->nsigw;
    int64_t *ids = malloc(n * sizeof(*ids));
    bool *yes = malloc(n * sizeof(*yes));
    if (!ids || !yes) {
        free(ids);
        free(yes);
        return -1;
    }
    for (size_t i = 0; i < n; i++) ids[i] = vs->sigw[i].id;
    int rc = all ? 0 : ids_are_signers(x, ids, n, yes, true);     /* (a reload of everything releases them all: the metadata is not read) */
    if (rc != 0) {
        free(ids);
        free(yes);
        if (rc == SIGW_OOM) return -1;
        x->st.dberr = rc;
        return -2;
    }
    for (size_t i = 0; i < n && rc == 0; i++)                 /* (0.7: one that still waits after a start stays: st_drain(); at a start and in a diff that keeps the holds the entry is put off and the
                                                               * signer's state decides, st_emit_row(): a listed zone of the signer without a state row stays held) */
        if ((all || !yes[i]) && !idset_has(x->st.w, ids[i])) rc = st_entry_for(x, ids[i], false, false);
    free(ids);
    free(yes);
    return rc;
}

#define ST_RUN_GAP 8                        /* ids that are at most this far apart are read together */

/* Follow the change log from *cursor to its end (pages of ST_PAGE log rows).  *gap: the log does not reach back to the cursor; nothing of that drain
 * is trusted and the caller makes a pass.  On 0 and no gap, *cursor is the position to continue from.  0, or an EXIT_* status. */
static int st_drain(ctx_t *x, const db_schema_info_t *si, uint64_t *cursor, bool *gap_out) {
    (void)si;
    struct lio *io = x->io;
    vstate_t *vs = &io->vst[x->vslot];
    const bool hold = sigw_auto(x);
    const bool prime_owed = !vs->prod_primed;
    if (prime_owed) {                                        /* 0.8 A10: the catalogs of this source, once for each start of the process (primed when this drain has ended, H1) */
        const int pr = producers_prime(x);
        if (pr != 0) return pr;
    }
    db_change_pos_t *pos = &vs->chpos;                       /* (the drain before this one left what it delivered there, when it ended at this cursor: PostgreSQL skips those rows) */
    if (pos->cursor != *cursor || pos->seq != 0) db_change_pos_init(pos, *cursor);
    const uint64_t start = *cursor;
    x->st.ch_cursor = start;                                 /* (a message st_ch_add() ends early carries the start, as a page that is not the last) */
    st_items_t it = { malloc(ST_PAGE * sizeof(st_item_t)), 0, ST_PAGE };
    unsigned pages = 0;
    bool *held = calloc(ST_PAGE, sizeof(bool));
    bool *seen = calloc(ST_PAGE, sizeof(bool));
    int64_t *ids = malloc(ST_PAGE * sizeof(int64_t));
    bool *yes = malloc(ST_PAGE * sizeof(bool));
    int status = EXIT_OK;
    *gap_out = false;
    x->st.sent_changes = false;
    x->st.fail = false;
    x->st.dberr = 0;
    if (!it.v || !held || !seen || !ids || !yes) {
        status = EXIT_ERROR;
        lg(LOG_ERR, "out of memory");
        x->oom = true;
        goto out;
    }
    if (prime_owed && st_late_prime(x) != 0) {               /* H1: an entry for every catalog, with the stamp of its members as they are now */
        status = EXIT_ERROR;
        lg(LOG_ERR, "out of memory");
        x->oom = true;
        goto out;
    }
    sigw_clean(vs);
    if (vs->nsigw) {                                      /* the zones that waited for the signer: released by a reload, or when they are not the signer's any more */
        int rc = st_sigw_release(x, vs, !hold);
        if (rc == -2) {
            status = db_err(x, x->st.dberr, "reading the zone");
            goto out;
        }
        if (rc == 0 && x->st.nlate) rc = st_late_flush(x, false);
        if (rc == -2) {
            status = db_err(x, x->st.dberr, "reading the members of a catalog");
            goto out;
        }
        if (rc != 0) {
            status = EXIT_ERROR;
            if (!x->io_error) {
                lg(LOG_ERR, "out of memory");
                x->oom = true;
            }
            goto out;
        }
    }
    /* 0.7 signer-wait (d): the first load after a start says again which zones wait for the signer (x->st.w, the signer's state): an upsert with KDB_EF_HOLD each, so that the Backend keeps the
     * signed version it has (it carried the holds of before the start until this batch ends) */
    for (size_t i = 0; x->st.w && i < x->st.w->n; i++) {
        const int rc = st_entry_for(x, x->st.w->v[i], true, false);
        if (rc == -2) {
            status = db_err(x, x->st.dberr, "reading the zone");
            goto out;
        }
        if (rc != 0 || x->io_error) {
            status = EXIT_ERROR;
            if (!x->io_error) {
                lg(LOG_ERR, "out of memory");
                x->oom = true;
            }
            goto out;
        }
    }
    for (;;) {
        bool more = false, gap = false;
        it.n = 0;
        int rc = x->drv->changes_page(x->conn, pos, ST_PAGE, st_item_cb, &it, &more, &gap);
        if (rc != 0) {
            status = db_err(x, rc, "reading the change log");
            goto out;
        }
        /* The life of the server is read in the statement of the first page too: the one the identity was made with came from a statement of its own,
         * and a pooler that moved the session to another server between the two (a failover it hides) must not make this drain follow the cursor of the
         * other server.  Another life: a gap, so a pass (whose drain checks again: a mismatch there is retried).  `store none` needs no such check: its
         * cursor, its read of the change log and the life of the server are read in one transaction (plan_diff(), inside the load's snapshot). */
        if (!gap && pages == 0 && x->drv->server_epoch && strcmp(pos->epoch, x->st.epoch) != 0) {
            lg(LOG_NOTICE, "view '%s': the life of the database server changed while the change log was read; listing every zone", io->vnames[x->vslot]);
            gap = true;
        }
        pages++;
        if (gap) {
            *gap_out = true;
            x->st.bad_change = pos->bad[0] != '\0';
            if (x->st.bad_change) lg(LOG_ERR, "view '%s': a row of the change log names no zone (%s): it is passed over, and every zone is listed once in its place", io->vnames[x->vslot], pos->bad);
            kdb_enc_reset(&x->enc);
            x->st.msg_open = false;
            goto out;
        }
        /* the entries of a one-zone reload that read the zone as it was (signer zones) are not changes any more */
        size_t w = 0;
        for (size_t i = 0; i < it.n; i++)
            if (!(vs->ncov && cov_range(vs, x->drv->changes_unsettled, it.v[i].id, it.v[i].lo, it.v[i].hi))) it.v[w++] = it.v[i];
        it.n = w;
        qsort(it.v, it.n, sizeof(*it.v), cmp_item_id);       /* (one entry per domain in a page: the order of the entries does not matter, the runs of ids do) */
        memset(held, 0, it.n * sizeof(bool));
        memset(seen, 0, it.n * sizeof(bool));
        if (hold && it.n) {                                  /* signer-wait: which of the upserts are zones the signer keeps */
            size_t k = 0;
            for (size_t i = 0; i < it.n; i++)
                if (it.v[i].op == KDB_CH_UPSERT) ids[k++] = it.v[i].id;
            int rs = ids_are_signers(x, ids, k, yes, true);
            if (rs == SIGW_OOM) {
                status = EXIT_ERROR;
                lg(LOG_ERR, "out of memory");
                x->oom = true;
                goto out;
            }
            if (rs != 0) {                                   /* (the zones are not sent without knowing: the drain is made again from the cursor) */
                status = db_err(x, rs, "reading the metadata X-KARIDNS-SIGNER");
                goto out;
            }
            k = 0;
            for (size_t i = 0; i < it.n; i++)
                if (it.v[i].op == KDB_CH_UPSERT) held[i] = yes[k++];
        }
        for (size_t i = 0; x->st.w && i < it.n; i++)                 /* (0.7: the first load after a start: the zones that wait for the signer) */
            if (it.v[i].op == KDB_CH_UPSERT && idset_has(x->st.w, it.v[i].id)) held[i] = true;
        for (size_t i = 0; i < it.n;) {
            int rc2 = 0;
            if (it.v[i].op == KDB_CH_DELETE) {
                pc_forget(x_vname(x), it.v[i].id);
                sigw_del(io, vs, it.v[i].id);
                if (vs->n_bad_said) st_bad_gone(vs, it.v[i].id);
                rc2 = st_ch_add(x, it.v[i].id, KDB_CH_DELETE, NULL, 0, false, 0, 0, 0, false, 0);
                i++;
            } else {
                size_t j = i;
                while (j + 1 < it.n && it.v[j + 1].op == KDB_CH_UPSERT && it.v[j + 1].id - it.v[j].id <= ST_RUN_GAP && it.v[j + 1].id - it.v[i].id < (int64_t)ST_PAGE) j++;
                if (j == i) {
                    rc2 = st_entry_for(x, it.v[i].id, held[i], false);
                } else {
                    st_run_t u = { x, it.v + i, held + i, seen + i, j - i + 1, 0, 0 };
                    int64_t last = 0;
                    unsigned nr = 0;
                    int rc3 = x->drv->manifest_page(x->conn, it.v[i].id - 1, (unsigned)(it.v[j].id - it.v[i].id + 1), st_run_cb, &u, &last, &nr);
                    if (u.rc != 0) {
                        rc2 = u.rc;
                    } else if (rc3 != 0 && rc3 != DB_STOPPED) {
                        x->st.dberr = rc3;
                        rc2 = -2;
                    } else {
                        for (size_t q = i; q <= j && rc2 == 0; q++)
                            if (!seen[q]) {                    /* not in the table any more */
                                st_rowinfo_t none = { false, false, false, false, 0, 0, NULL, NULL, 0, NULL };
                                rc2 = st_emit_row(x, it.v[q].id, &none, false, false);
                            }
                    }
                }
                i = j + 1;
            }
            if (rc2 == -2) {
                status = db_err(x, x->st.dberr, "reading the zone");
                goto out;
            }
            if (x->io_error) {                                 /* (a write failed: the stream is gone) */
                status = EXIT_ERROR;
                goto out;
            }
            if (rc2 != 0 || x->enc.err) {
                status = EXIT_ERROR;
                lg(LOG_ERR, "out of memory");
                x->oom = true;
                goto out;
            }
        }
        if (pc_any()) {                       /* 0.8 A10: the catalogs that these changes touch: a member that left or changed, or that names a catalog now (and the ones put off) */
            for (size_t i = 0; i < it.n; i++) ids[i] = it.v[i].id;
            int64_t *aff = NULL;
            size_t naff = 0;
            const int ar = producers_affected(x, ids, it.n, &aff, &naff);
            if (ar != 0) {
                status = ar;
                goto out;
            }
            for (size_t k = 0; k < naff; k++) {
                st_item_t key = { 0, 0, 0, aff[k], 0 };
                if (bsearch(&key, it.v, it.n, sizeof(*it.v), cmp_item_id)) continue;      /* (it changed itself: its entry is made with the others) */
                if (st_late_add(x, aff[k], false) != 0) {
                    free(aff);
                    status = EXIT_ERROR;
                    lg(LOG_ERR, "out of memory");
                    x->oom = true;
                    goto out;
                }
            }
            free(aff);
        }
        if (x->st.nlate && !more) {                        /* (once, at the last page: a bulk import of members would read the whole member list for each page of the change log, H3) */
            const int lr = st_late_flush(x, false);
            if (lr == -2) {
                status = db_err(x, x->st.dberr, "reading the members of a catalog");
                goto out;
            }
            if (lr != 0 || x->io_error) {
                status = EXIT_ERROR;
                if (!x->io_error) {
                    lg(LOG_ERR, "out of memory");
                    x->oom = true;
                }
                goto out;
            }
        }
        {
            const int pr = st_pend_flush(x);
            if (pr == -2) {
                status = db_err(x, x->st.dberr, "reading the signer's state");
                goto out;
            }
            if (pr != 0 || x->io_error) {
                status = EXIT_ERROR;
                if (!x->io_error) {
                    lg(LOG_ERR, "out of memory");
                    x->oom = true;
                }
                goto out;
            }
        }
        const bool last = !more;
        if (x->st.msg_open || (last && x->st.sent_changes)) {
            /* (while a domain has a name that is no value the Backend keeps no cursor: a loader that starts again reads the log from the one before, or makes the pass again; vstate_t.noname) */
            const bool keep = last && vs->n_noname == 0;
            if (st_ch_flush(x, keep ? pos->cursor : start, keep) != 0) {
                x->io_error = true;
                status = EXIT_ERROR;
                goto out;
            }
        }
        if (last) break;
        if (g_stop || io->eof || io->failed) {
            status = EXIT_ERROR;
            goto out;
        }
    }
    *cursor = pos->cursor;
    if (prime_owed) vs->prod_primed = true;
out:
    st_pend_clear(x);
    if (status != EXIT_OK || *gap_out) db_change_pos_init(pos, *cursor);    /* (a drain that did not end: the next one reads every row from its cursor) */
    if (status != EXIT_OK) {
        kdb_enc_reset(&x->enc);
        x->st.msg_open = false;
    }
    free(it.v);
    free(held);
    free(seen);
    free(ids);
    free(yes);
    return status;
}


/* the zones that wait for the signer (signer_wait_set()) into *w, and x->st.w; the zones of the signer (signer_zones(), the metadata value as ids_are_signers() reads it) into *sg, and
 * x->st.sig: only their entries, and those of the listed zones, are put off for the second look (st_pend_flush()).  A zone marked for the signer after this read is one with no signed version
 * (no state row yet).  0, or an EXIT_* status */
static int st_wait_set(ctx_t *x, idset_t *w, idset_t *sg, bool say) {
    free(w->v);
    free(sg->v);
    memset(sg, 0, sizeof(*sg));
    x->st.sig = NULL;
    x->st.sig_known = false;
    if (!x->io || !x->io->cfg.signer_wait) {             /* signer-wait no: nothing waits and nothing is put off (round 3 loader#1: the zones of the signer were still put off and held) */
        memset(w, 0, sizeof(*w));
        x->st.w = NULL;
        x->st.w_read = false;
        return EXIT_OK;
    }
    int rc = signer_wait_set(x, true, w, say);
    if (rc == 0 && x->drv->signer_zones) {
        rc = x->drv->begin_snapshot(x->conn);
        if (rc == 0) {
            rc = x->drv->signer_zones(x->conn, signer_ids_cb, sg);
            const int ec = x->drv->end_snapshot(x->conn);
            if (rc == DB_STOPPED && sg->oom) rc = SIGW_OOM;
            if (rc == 0) rc = ec;
        }
        if (rc == 0) {
            x->st.sig = sg;
            x->st.sig_known = true;
        }
    }
    if (rc == SIGW_OOM) {
        lg(LOG_ERR, "out of memory");
        x->oom = true;
        return EXIT_ERROR;
    }
    if (rc != 0) return db_err(x, rc, "reading the signer's state (karidns_signer_state)");
    x->st.w = w->n ? w : NULL;
    x->st.w_read = true;
    return EXIT_OK;
}

/* the entry of this zone is put off for the second look at the signer's state (st_pend_flush()): a zone of the signer (or, when they cannot be listed, any zone with a state row), or a listed one */
static bool st_put_off(const ctx_t *x, int64_t id, bool has_state, bool listed) {
    if (listed) return true;
    return x->st.sig_known ? idset_has(x->st.sig, id) : has_state;
}

/* Is a domain left whose name is no value, of those that were met?  (Read again at each load that has something to read, VS_NONAME_MAX lookups at most; one that cannot be read is left.  When there were more
 * than are noted, and none of the noted ones is left, the database is asked for any.) */
static bool st_noname_left(ctx_t *x, vstate_t *vs) {
    unsigned w = 0;
    for (unsigned i = 0; i < vs->n_noname; i++) {
        st_look_t l;
        if (st_lookup(x, vs->noname[i], &l) != 0 || (l.found && (l.badw & DB_MB_NAME))) vs->noname[w++] = vs->noname[i];
    }
    vs->n_noname = w;
    if (w == 0 && vs->noname_more) {
        int64_t id = 0;
        if (x->drv->unreadable_name && x->drv->unreadable_name(x->conn, 0, &id) != 0) return true;
        vs->noname_more = id != 0;
        if (id != 0) vs->noname[vs->n_noname++] = id;
    }
    return vs->n_noname != 0;
}

/* No zone has the name that a one-zone request asks for.  Is that so because the name of a domain cannot be read?  Then the zone is not taken for deleted.  id: the domain that the Backend's zone is, 0 when that is
 * not known: then any such domain may be the zone.  (What the loader has met before does not tell: nothing may have been read since the name changed.)  0: no; else an EXIT_* status, x->errtext says why. */
static int one_unreadable(ctx_t *x, const char *zone, int64_t id) {
    vstate_t *vs = &x->io->vst[x->vslot];
    int64_t f = 0;
    if (x->one_found) return 0;
    if (x->drv->unreadable_name) {
        /* (any: a scan, in the thread that does everything else too.  Its answer "none" holds until the database changes, so that a script that reloads a thousand zones that are gone makes one scan) */
        uint64_t pos = 0;
        int64_t schema = 0;
        struct stat sb;
        const bool key = id == 0 && x->one_file && x->drv->names_logged && x->drv->names_logged(x->conn, &schema) && x->drv->changes_max && stat(x->one_file, &sb) == 0 && x->drv->changes_max(x->conn, &pos) == 0 && pos != 0;
        if (key && vs->names_ok.pos == pos && vs->names_ok.schema == schema && vs->names_ok.dev == sb.st_dev && vs->names_ok.ino == sb.st_ino && vs->names_ok.mtime == sb.st_mtime && vs->names_ok.size == sb.st_size) return 0;
        const int rc = x->drv->unreadable_name(x->conn, id, &f);
        if (rc != 0) return db_err(x, rc, "looking for a domain whose name is no value");
        if (id == 0) vs->names_ok.pos = 0;
        if (key && f == 0) {
            vs->names_ok.pos = pos;
            vs->names_ok.schema = schema;
            vs->names_ok.dev = sb.st_dev;
            vs->names_ok.ino = sb.st_ino;
            vs->names_ok.mtime = sb.st_mtime;
            vs->names_ok.size = sb.st_size;
        }
    } else if (vs->n_noname && st_noname_left(x, vs)) {
        for (unsigned i = 0; i < vs->n_noname && f == 0; i++)
            if (id == 0 || vs->noname[i] == id) f = vs->noname[i];
    }
    if (f == 0) return 0;
    snprintf(x->errtext, sizeof(x->errtext), "no zone has this name, and domains.id %lld has a name that cannot be read: it %s this zone, which is not deleted", (long long)f, id ? "is" : "may be");
    x->told = true;
    lg(LOG_ERR, "zone '%s': %s", zone, x->errtext);
    return EXIT_ERROR;
}

/* One view of a source that has karidns_zone_state and karidns_changes: a drain from the cursor, or a pass and a drain.  ST_PLAIN: the source lacks either (the caller lists it).
 * 0, or an EXIT_* status.  The connection is the load's own, opened and closed here; no snapshot is held between pages. */
static int store_view(ctx_t *x, const db_source_t *src, const lview_t *v) {
    struct lio *io = x->io;
    vstate_t *vs = &io->vst[x->vslot];
    const char *vn = io->vnames[x->vslot];
    bool reused = false;
    dev_t fdev = 0;
    ino_t fino = 0;
    db_source_t rsrc = *src;
    rsrc.bad_rows = true;                                  /* (a reader of many zones: a cell that is no value costs its own zone) */
    src = &rsrc;
    x->st.bad_more = x->st.bad_change = false;
    int rc = conn_for(x, src, &reused, &fdev, &fino);
    if (rc != 0) return rc;
    int status = EXIT_OK;
    idset_t wset = { 0 }, sset = { 0 };
    db_schema_info_t si;
    memset(&si, 0, sizeof(si));
    if ((rc = x->drv->check_schema(x->conn, &si)) != 0) {
        status = db_err(x, rc, "schema");
        goto out;
    }
    /* review of 2026-12-11 (round 2): a source with karidns_zone_state but without karidns_changes is plain as well.  Its stamps never move (the generation follows the change log only:
     * the trigger karidns_changes_generation, karidns_log_domains() on PostgreSQL), so a pass of stamps said "unchanged" for every zone the Backend had, whatever was edited: no auto
     * reload, no `karictl reload`, no restart read a changed zone (only `reload <zone> force`).  The plain pass compares the SOA serials, as `store none` does (st_emit_listed()). */
    if (!si.has_zone_state || !si.has_changes || !x->drv->manifest_page || !x->drv->changes_page || !x->drv->current_cursor) {
        status = ST_PLAIN;
        goto out;
    }
    char epoch[24] = "";
    if (x->drv->server_epoch && (rc = x->drv->server_epoch(x->conn, epoch, sizeof(epoch))) != 0) {
        status = db_err(x, rc, "reading the life of the server");
        goto out;
    }
    st_ident(src, epoch, x->st.ident, &x->st.ident_len);
    memcpy(x->st.epoch, epoch, sizeof(x->st.epoch));
    x->st.w = NULL;
    x->st.w_read = false;
    x->st.sig = NULL;
    x->st.sig_known = false;
    /* 0.7 signer-wait (d): the first load after a start holds the zones that wait for the signer (a `reload -force` reads every zone as it is); so does a diff of everything that only stands
     * for one-zone requests that overflowed (sigw_keep): the requests of the signer it stands for are of zones that no longer wait; and (0.8) a reload of every zone without -force (hold_all) */
    if ((x->reconcile || x->hold_all) && !x->store_full) {
        if ((status = st_wait_set(x, &wset, &sset, true)) != EXIT_OK) goto out;
#ifdef KARIDNS_TEST_EVICT
        test_pause("KARIDNS_TEST_SIGW_PAUSE");
#endif
    }
    if (!vs->st_init) {                                    /* the first load of this process: the cursor the Backend kept (CONFIG) */
        vs->st_init = true;
        if (v->has_cursor && !vs->seq_valid) {
            vs_cursor(vs, v->cursor, true);
            memcpy(vs->ident, v->ident, v->ident_len);
            vs->ident_len = v->ident_len;
        }
    }
    bool full = x->store_full || vs->need_full || !vs->seq_valid;
    const char *why = x->store_full ? "a full pass was asked for" : vs->need_full ? "the database file was replaced, or the Backend's store could not record the batch before" : !vs->seq_valid ? "there is no cursor (first fill)" : "";
    if (!full && !st_ident_eq(vs->ident, vs->ident_len, x->st.ident, x->st.ident_len)) {
        full = true;
        why = "the database is not the one the cursor belongs to";
    }
    if (vs->n_noname && !st_noname_left(x, vs) && vs->noname_owed && !full) {
        full = true;
        why = "the names of the zones that were no values are repaired: what was not deleted then is looked at now";
    }
    uint64_t cursor = vs->seq;
    if (!full) {
        x->change_seq = cursor;
        bool gap = false;
        status = st_drain(x, &si, &cursor, &gap);
        if (status != EXIT_OK) goto out;
        if (gap) {
            full = true;
            why = x->st.bad_change ? "a row of the change log names no zone" : "the change log no longer reaches back to the cursor";
        } else {
            vs->seq = cursor;
            lgd(1, "view '%s': followed the change log to %llu: %u zone(s) upserted, %u deleted", vn, (unsigned long long)cursor, x->n_zones, x->n_deleted);
        }
    }
    if (full) {
        lg(vs->seq_valid || vs->need_full ? LOG_NOTICE : LOG_INFO, "view '%s': listing every zone (%s)", vn, why);
        vs_cursor(vs, vs->seq, false);                     /* a failed pass is made again, not followed from the old cursor; what a drain before delivered is not looked at */
        uint64_t c0 = 0;
        if ((rc = x->drv->current_cursor(x->conn, &c0)) != 0) {
            status = db_err(x, rc, "reading the change log position");
            goto out;
        }
        /* a pass of an auto batch (a change-log gap, a replaced database) does not know which zones changed: the zones the signer's state says wait are held,
         * as at a start (signer_wait_set()); else a zone the signer is still working on went out without KDB_EF_HOLD and its unsigned version was read.  The set is read (again) after the
         * cursor: what is written after it is in the drain that follows; a zone written while the pass runs is put off and looked at again (st_pend_flush()), as is one on the list of the
         * waiting zones.  The drain after the pass says the waiting zones again as CHANGES upserts (st_drain()), whose answers keep the list right. */
        if ((x->st.w_read || sigw_auto(x)) && !x->store_full && (status = st_wait_set(x, &wset, &sset, !x->st.w_read)) != EXIT_OK) goto out;      /* (said once a load) */
        const bool holds = x->st.w_read;
        if (holds) {
            vs->sigw_pass++;
#ifdef KARIDNS_TEST_EVICT
            test_pause("KARIDNS_TEST_SIGW_PAUSE");
#endif
        }
        x->change_seq = c0;
        sigw_clean(vs);
        was_forget(vs);
        status = st_pass(x, c0, true);
        if (status != EXIT_OK) goto out;
        cov_clear(vs);
        vs->need_full = false;
        if (vs->nsv || vs->sv_scan) sv_look_all(x->io, vs, false);
        memcpy(vs->ident, x->st.ident, x->st.ident_len);
        vs->ident_len = x->st.ident_len;
        cursor = c0;
        bool gap = false;
        status = st_drain(x, &si, &cursor, &gap);
        if (status != EXIT_OK) {
            vs_cursor(vs, c0, true);                       /* the pass is made; the drain is read again from where the pass began */
            goto out;
        }
        if (gap) {
            lg(LOG_ERR, "view '%s': the change log has a gap right after a pass; trying again later", vn);
            status = EXIT_RETRY;
            goto out;
        }
        vs->seq = cursor;
        vs->seq_valid = true;
    }
out:
    x->st.w = NULL;
    x->st.w_read = false;
    st_pend_clear(x);
    free(x->st.late);
    x->st.late = NULL;
    x->st.clate = 0;
    free(x->st.pend);
    x->st.pend = NULL;
    x->st.cpend = 0;
    x->st.sig = NULL;
    x->st.sig_known = false;
    free(wset.v);
    free(sset.v);
    if (x->conn) x->drv->close(x->conn);
    x->conn = NULL;
    return status;
}

/* The zones x->zones[] (a one-zone reload, or a source without karidns_zone_state or without karidns_changes, listed through list_zones() and the mapping) as store protocol messages:
 * a one-zone reload is a CHANGES entry that forces the body (or a ZONE_DELETE by name when the database has no such zone), a whole plain source a pass
 * with serials in place of stamps.  Called inside the snapshot of run_view_once().  0, or an EXIT_* status. */
/* the serial an entry of the plain pass carries for the zone z: the serial of its SOA, for a catalog the serial its body will have (a database error leaves the serial of the SOA, the body says why) */
static uint32_t listed_serial(ctx_t *x, const zinfo_t *z) {
    uint32_t serial = z->serial;
    if (z->has_serial && zinfo_is_producer(z)) (void)producer_entry_serial(x, z, &serial);
    return serial;
}

static int st_emit_listed(ctx_t *x, const db_schema_info_t *si, const char *only_zone) {
    struct lio *io = x->io;
    vstate_t *vs = &io->vst[x->vslot];
    x->st.ident_len = 0;                                   /* (no identity: a plain source has no cursor) */
    if (only_zone) {
        char canon[DNS_NAME_TEXT_SIZE];
        if (x->nz == 0) {                                  /* not in the database (or not this view's): the Backend deletes it by name */
            if (!pdns_canonical_zone_name(only_zone, canon)) return 0;
            const int un = one_unreadable(x, canon, 0);
            if (un != 0) return un;
            gone_t g;
            snprintf(g.name, sizeof(g.name), "%s", canon);
            g.source_id = 0;
            if (send_delete(x, &g) != 0) {
                x->io_error = true;
                return EXIT_ERROR;
            }
            return 0;
        }
        const zinfo_t *z = &x->zones[0];
        const char *tr = zone_type_reason(z->type);
        if (tr || !z->canon) {
            if (send_simple_header(x) != 0 || send_failed(x, z, tr ? tr : "the zone name cannot be written as a canonical name") != 0) {
                x->io_error = true;
                return EXIT_ERROR;
            }
            return 0;
        }
        /* the version stamp of the zone (karidns_zone_state, read in this snapshot) as a drain sends it: without it the Backend compared the serial, and a change that kept the
         * serial (a reload request for a zone whose records changed) was "unchanged".  A source without karidns_changes has none: its stamps do not move (store_view()) */
        st_look_t sl;
        const bool stamped = si->has_zone_state && si->has_changes && x->drv->manifest_page && st_lookup(x, z->id, &sl) == 0 && sl.found && sl.has_state;
        x->st.ch_cursor = vs->seq;
        uint64_t zgen = stamped ? sl.gen : 0;
        uint32_t zserial = z->serial;
        if (zinfo_is_producer(z)) {                           /* 0.8 A10: the stamp of a catalog has its members in it; without a stamp the entry carries the serial of the catalog */
            uint64_t ms = 0;
            const int pr = stamped ? producer_stamp(x, z->id, z->name, &ms) : z->has_serial ? producer_entry_serial(x, z, &zserial) : 0;
            if (pr != 0) return pr;
            zgen ^= ms;
        }
        uint64_t m = 0;
        bool yes = false, wait = false, cov = false;
        uint64_t xs[COV_XIDS];
        unsigned nx = 0;
        if (si->has_changes && io->cfg.signer_wait && x->drv->changes_max && cov_read(x, z->id, &m, xs, &nx) == 0) {
            cov = true;
            (void)ids_are_signers(x, &z->id, 1, &yes, false);          /* (inside the reload's snapshot; a read that fails: no cover mark, the zone may be listed once more) */
            const int wr = yes && stamped ? one_waits(x, vs, z->id, &wait) : 0;
            if (wr == SIGW_OOM) {
                x->oom = true;
                return EXIT_ERROR;
            }
            if (wr != 0) return db_err(x, wr, "reading the signer's state (karidns_signer_state)");
        }
        /* 0.8: a version that waits for the signer is held (hold_one).  FORCE makes the Backend take the body whatever the signer's state is when it is read (it leaves the flag out for a request that
         * did not say `force`): not for a zone of the signer, which somebody can edit before that. */
        const uint8_t ef = wait ? KDB_EF_HOLD : yes && x->hold_one && !x->req_id ? 0 : KDB_EF_FORCE;
        if (wait && sigw_add(io, vs, z->id, z->name, stamped ? zgen : 0, stamped ? sl.at : 0) != 0) {
            x->oom = true;
            return EXIT_ERROR;
        }
        if (st_ch_add(x, z->id, KDB_CH_UPSERT, z->canon, zone_sec_kind(z->type), stamped, zgen, stamped ? sl.at : 0, ef, z->has_serial, zserial) != 0 ||
            st_ch_flush(x, vs->seq, false) != 0) {
            if (!x->io_error) {
                x->io_error = !x->enc.err;
                x->oom = x->enc.err;
            }
            return EXIT_ERROR;
        }
        if (x->sv_ask && sv_named(io, vs, z->id, z->canon, stamped && !zinfo_is_producer(z), zgen, stamped ? sl.at : 0, x->force) != 0) {      /* (the stamp of a catalog does not only go up) */
            x->oom = true;
            return EXIT_ERROR;
        }
        if (wait) return 0;
        sigw_del(io, vs, z->id);
        /* item C: the rows of the change log of a signer zone up to now are in what the reload reads (as plan_diff() did) */
        if (cov && yes) {
            if (cov_set(vs, z->id, m, xs, nx) != 0) return EXIT_ERROR;
        } else if (cov) {
            cov_del(vs, z->id);
        }
        return 0;
    }
    const bool nolog = si->has_zone_state;                /* (karidns_zone_state without karidns_changes: store_view()) */
    if (x->nz > ST_PLAIN_WARN && !vs->plain_warned) {
        vs->plain_warned = true;
        if (nolog)
            lg(LOG_WARNING, "view '%s': a source without karidns_changes is unsuited above %u zones (%zu here): every change lists every zone; the change log is required for this size",
               io->vnames[x->vslot], ST_PLAIN_WARN, x->nz);
        else
            lg(LOG_WARNING, "view '%s': a plain PowerDNS schema (no karidns_zone_state) is unsuited above %u zones (%zu here): every change lists every zone; "
                            "apply db/karidns_ext.*.sql (schema version 3)", io->vnames[x->vslot], ST_PLAIN_WARN, x->nz);
    }
    if (nolog && !vs->nolog_warned) {
        vs->nolog_warned = true;
        lg(LOG_NOTICE, "view '%s': the database has no usable change log (karidns_changes); every change lists every zone again and zones are compared by serial only, so an edit that keeps "
                       "the serial is not picked up (apply db/karidns_ext.*.sql, or 'karictl reload <zone> force')", io->vnames[x->vslot]);
    }
    /* 0.7 signer-wait (d): a pass of a start, of an auto batch or of a diff that keeps the holds (store_view()) holds the zones the signer's state says wait: their entries carry
     * KDB_EF_HOLD.  The set is read in this snapshot, the one the zone list was read in, so nothing is put off for a second look (st_pend_flush() of a pass of stamps).  A reload
     * of everything and `signer-wait no` hold nothing: their entries let the held zones go (the Backend reads them as they are). */
    idset_t w = { 0 };
    const bool holds = io->cfg.signer_wait && (x->reconcile || x->hold_all || sigw_auto(x)) && !x->store_full;
    if (holds) {
        const int rc = signer_wait_set(x, false, &w, true);
        if (rc == SIGW_OOM) {
            lg(LOG_ERR, "out of memory");
            x->oom = true;
            return EXIT_ERROR;
        }
        if (rc != 0) return db_err(x, rc, "reading the signer's state (karidns_signer_state)");
        vs->sigw_pass++;
    }
    /* a plain source has no cursor: one kept from a change log that is gone is not followed when the log comes back (it begins again from 1), the next pass of stamps lists every zone */
    vs_cursor(vs, vs->seq, false);
    cov_clear(vs);
    vs->need_full = false;
    if (vs->nsv || vs->sv_scan) sv_look_all(io, vs, false);
    x->change_seq = vs->seq;
    x->st.bad_more = false;
    vs->n_noname = 0;                                      /* (a plain source is listed at every change: nothing is owed) */
    vs->noname_owed = vs->noname_more = false;
    st_bad_sweep(vs, true);
    size_t noname = 0;
    int status = EXIT_OK;
    if (st_man_begin_msg(x, x->nz, 0, false, KDB_MF_PLAIN) != 0) {
        x->io_error = true;
        status = EXIT_ERROR;
        goto out;
    }
    x->st.fail = false;
    for (size_t i = 0; i < x->nz; i++) {
        const zinfo_t *z = &x->zones[i];
        uint8_t kind;
        const unsigned badw = !z->bad ? 0 : !z->name ? DB_MB_NAME : !z->type ? DB_MB_TYPE : DB_MB_VIEWS;      /* (any other cell that is no value: the body is refused, as with the mapping) */
        const char *tr = st_type(z->type, badw, &kind);
        const bool held = idset_has(&w, z->id);
        if (z->bad) st_bad_note(x, z->id, badw, z->bad);
        else if (vs->n_bad_said) st_bad_gone(vs, z->id);
        if (badw & DB_MB_NAME) {                           /* (it is there, and cannot be listed: the pass is not complete) */
            char t[40];
            snprintf(t, sizeof(t), "domains.id %lld", (long long)z->id);
            st_skip_note(x, t, "its name is no value");
            noname++;
            st_noname_add(vs, z->id);
        } else if (tr || !z->canon) {
            st_skip_note(x, z->name ? z->name : "?", tr ? "type" : "not a valid domain name");
        } else if ((held && sigw_hold(io, vs, z->id, z->name, 0, 0) != 0) ||
                   st_man_add(x, z->id, z->canon, kind, false, 0, 0, z->has_serial, listed_serial(x, z), held ? KDB_EF_HOLD : 0) != 0) {
            if (!x->io_error) {                                /* (else the message st_man_add() ended could not be written) */
                lg(LOG_ERR, "out of memory");
                x->oom = true;
            }
            status = EXIT_ERROR;
            goto out;
        }
    }
    st_bad_sweep(vs, false);
    if (st_man_flush(x) != 0 || st_man_end_msg(x, 0, false, noname == 0) != 0) {
        x->io_error = true;
        status = EXIT_ERROR;
        goto out;
    }
    st_pass_log(x);
    /* no drain follows, whose answers would correct the list: what this pass did not hold leaves the list of the waiting zones (all of them when it held nothing: `signer-wait no`,
     * round 3 loader#1, or a reload of everything, whose entries let the Backend's holds go) */
    sigw_clean(vs);
    size_t keep = 0;                                      /* (one pass: a sigw_del() of each would move the tail every time, R1-2) */
    for (size_t i = 0; i < vs->nsigw; i++) {
        if (!holds || vs->sigw[i].mark != vs->sigw_pass) {
            free(vs->sigw[i].name);
            io->status_dirty = true;
        } else {
            vs->sigw[keep++] = vs->sigw[i];
        }
    }
    vs->nsigw = keep;
    if (nolog && x->st.entries > ST_PLAIN_WARN) vs->hold_until = dns_mono_ms() + 10 * (dns_mono_ms() - x->list_t0);     /* D3: above 100,000 zones the next pass (the read of the zone list and its messages) is not made before ten times this long */
out:
    free(w.v);
    return status;
}


/* ---- 0.7: the lookup of a name (FETCH_REQ mode KDB_FETCH_LOOKUP, fetch stream) ----
 * The Backend's first start has not listed every zone yet and a query asks for a name that none of the zones it knows covers: which zone of this view encloses the name?  The candidates are the name and its parent
 * names (never the root), asked of the database in one statement (find_zones_in()), the closest first.  The first one that the view serves (the mapping of karidns_domain_views, the rule of a pass) and whose type
 * and name the pass offers too is the answer, described as a MANIFEST entry would describe it (the identity, the kind, the stamp); a closer zone that is not served here does not hide the zones above it.  Only a
 * primary zone is an answer: when the closest zone the view serves is a secondary or a catalog one, nothing is found (the Backend serves those from its heap once the pass has had them loaded).  LOOKUP_RESULT
 * says what was found, or that nothing was; a database error is ZONE_FAILED (fetch_one()).  The connection and the snapshot are those of a fetch. */
static int lookup_send(ctx_t *x, const char *canon, int64_t id, uint8_t kind, bool stamped, uint64_t gen, uint64_t at, bool has_serial, uint32_t serial) {
    x->lk_found = canon != NULL;
    if (canon) {
        x->lk_id = id;
        snprintf(x->lk_name, sizeof(x->lk_name), "%s", canon);
    }
    if (kdb_enc_begin(&x->enc, KDB_T_LOOKUP_RESULT) != 0 || kdb_enc_u64(&x->enc, 1, x->fetch_req) != 0 || kdb_enc_u16(&x->enc, 2, x->view) != 0 ||
        kdb_enc_u8(&x->enc, 3, canon ? 1 : 0) != 0 ||
        (canon && (kdb_enc_i64(&x->enc, 4, id) != 0 || kdb_enc_name(&x->enc, 5, canon) != 0 || kdb_enc_u8(&x->enc, 6, kind) != 0 || kdb_enc_u64(&x->enc, 7, gen) != 0 ||
                   kdb_enc_u64(&x->enc, 8, at) != 0 || (stamped && kdb_enc_u8(&x->enc, 9, KDB_EF_STAMPED) != 0) || (has_serial && kdb_enc_u32(&x->enc, 10, serial) != 0))) ||
        kdb_enc_end(&x->enc) != 0) {
        x->oom = true;
        return EXIT_ERROR;
    }
    if (!(canon && x->lk_full)) x->n_zones++;              /* (the answer is the whole of a lookup; with the body to follow the zone it sends is what counts) */
    fw_lock(x);
    int rc = send_enc(x);
    fw_unlock(x);
    if (rc != 0) {
        x->io_error = true;
        return EXIT_ERROR;
    }
    return 0;
}

/* does the mapping give the zone `id` to the view (the rule of apply_mapping(): no row, or a row for this view)? */
typedef struct { const char *view; bool any, mine; } lk_map_t;
static int lk_map_cb(void *ud, int64_t did, const char *vn) {
    (void)did;
    lk_map_t *m = ud;
    m->any = true;
    if (!vn || strcasecmp(vn, m->view) == 0) m->mine = true;      /* (a name that is no value: st_mapped()) */
    return 0;
}

static int lookup_mapped(ctx_t *x, const db_schema_info_t *si, int64_t id, bool *mapped) {
    *mapped = true;
    if (!x->map_view || !si->has_domain_views) return 0;
    lk_map_t m = { x->map_view, false, false };
    int rc = x->drv->scan_domain_views(x->conn, &id, lk_map_cb, &m);
    if (rc != 0) return db_err(x, rc, "reading karidns_domain_views");
    *mapped = !m.any || m.mine;
    return 0;
}

/* the candidates of a lookup: the query name, then every parent up to (not including) the root, at most `cap`; names[i] points into qname */
static size_t lookup_names(const char *qname, const char **names, size_t cap) {
    size_t n = 0;
    for (const char *p = qname; *p && !(p[0] == '.' && p[1] == '\0') && n < cap;) {          /* (the name that starts at p) */
        names[n++] = p;
        const char *dot = strchr_unescaped(p, '.');
        if (!dot) break;
        p = dot + 1;
    }
    return n;
}

static int fetch_fail(ctx_t *x, const freq_t *r, const char *reason);
static int cmp_zinfo_id(const void *a, const void *b) {
    int64_t x = ((const zinfo_t *)a)->id, y = ((const zinfo_t *)b)->id;
    return x < y ? -1 : x > y;
}

/* 0.7: the mapping of the zones of a fetch batch (fetch_resolve()) in ONE statement (scan_domain_views_in) instead of one scan_domain_views() per zone (PostgreSQL:
 * DECLARE, FETCH, CLOSE for every zone, also with an empty table; a FreeBSD VM, 100,000 zones: 3 of the 3.2 statements a zone, the PostgreSQL server's CPU 6.8 s -> 2.0 s).
 * The rule is lookup_mapped()'s for each zone: mapped = no row, or a row whose view_name is this view (strcasecmp(), so every spelling of it; a duplicate row or rows
 * of other views change nothing; a NULL view_name is no row, the drivers skip it).  It is read in the snapshot of the fetch, as lookup_mapped() reads it: a mapping
 * that changed after the pass that offered the zone is the mapping of now (a zone moved to another view is ZONE_FAILED "not mapped to this view").  The rows are
 * untrusted: a row of a domain id that was not asked for is an error (the result is not the statement's); a view_name comes cut to DB_VIEWS_IN_NAME_MAX characters
 * by PostgreSQL, which cannot make it equal to a view name shorter than that (the caller checks). */
typedef struct { const char *view; const int64_t *ids; size_t n; bool any[DB_IN_MAX], mine[DB_IN_MAX]; bool stray; int64_t stray_id; } bmap_t;
static int bmap_cb(void *ud, int64_t did, const char *vn) {
    bmap_t *m = ud;
    const int64_t *p = bsearch(&did, m->ids, m->n, sizeof(*m->ids), cmp_i64);
    if (!p) {
        m->stray = true;
        m->stray_id = did;
        return 1;
    }
    m->any[p - m->ids] = true;
    if (!vn || strcasecmp(vn, m->view) == 0) m->mine[p - m->ids] = true;
    return 0;
}

/* mapped[i] for the zones zs[0..n) (NULL: no zone; then mapped[i] is true and not used), as lookup_mapped() gives it: one statement for every DB_IN_MAX distinct ids (a fetch
 * batch is one; the candidates of the lookups of a batch may be more).  0, or an EXIT_* status. */
static int batch_mapped(ctx_t *x, const db_schema_info_t *si, zinfo_t *const *zs, size_t n, bool *mapped) {
    for (size_t i = 0; i < n; i++) mapped[i] = true;
    if (!x->map_view || !si->has_domain_views) return 0;
    if (!x->drv->scan_domain_views_in || strlen(x->map_view) >= DB_VIEWS_IN_NAME_MAX) {      /* (a view name a cut name could equal: zone by zone; none is that long) */
        for (size_t i = 0; i < n; i++) {
            int rc = zs[i] ? lookup_mapped(x, si, zs[i]->id, &mapped[i]) : 0;
            if (rc != 0) return rc;
        }
        return 0;
    }
    int64_t *ids = malloc((n ? n : 1) * sizeof(*ids));
    bmap_t *m = malloc(sizeof(*m));
    if (!ids || !m) {
        free(ids);
        free(m);
        lg(LOG_ERR, "out of memory");
        x->oom = true;
        return EXIT_ERROR;
    }
    size_t nid = 0;
    for (size_t i = 0; i < n; i++)
        if (zs[i]) ids[nid++] = zs[i]->id;
    size_t u = nid ? 1 : 0;                               /* (strictly ascending: one id per zone) */
    qsort(ids, nid, sizeof(ids[0]), cmp_i64);
    for (size_t i = 1; i < nid; i++)
        if (ids[i] != ids[u - 1]) ids[u++] = ids[i];
    int ret = 0;
    for (size_t pos = 0; pos < u && ret == 0; pos += DB_IN_MAX) {
        const size_t k = u - pos > DB_IN_MAX ? DB_IN_MAX : u - pos;
        memset(m, 0, sizeof(*m));
        m->view = x->map_view;
        m->ids = ids + pos;
        m->n = k;
        int rc = x->drv->scan_domain_views_in(x->conn, ids + pos, k, bmap_cb, m);
        if (m->stray) {
            lg(LOG_ERR, "reading karidns_domain_views: the result has a row of domain id %lld, which was not asked for", (long long)m->stray_id);
            snprintf(x->errtext, sizeof(x->errtext), "reading karidns_domain_views: the result has a row of domain id %lld, which was not asked for", (long long)m->stray_id);
            ret = EXIT_ERROR;
            break;
        }
        if (rc != 0) {
            ret = db_err(x, rc, "reading karidns_domain_views");
            break;
        }
        for (size_t i = 0; i < n; i++) {
            const int64_t *p = zs[i] ? bsearch(&zs[i]->id, ids + pos, k, sizeof(ids[0]), cmp_i64) : NULL;
            if (p) mapped[i] = !m->any[p - (ids + pos)] || m->mine[p - (ids + pos)];
        }
    }
    free(ids);
    free(m);
    return ret;
}

/* ---- 0.7: the lookups of a batch, answered together ---- */
typedef struct { const zinfo_t *z; bool stamped; uint64_t gen, at; } lk_pick_t;      /* z NULL: no zone answers the name */

/* the stamps of the zones of the answers (manifest_in(): untrusted rows; a row of an id that was not asked for is an error, a second row of an id is ignored) */
typedef struct { const int64_t *ids; size_t n; bool found[DB_IN_MAX], has_state[DB_IN_MAX]; uint64_t gen[DB_IN_MAX], at[DB_IN_MAX]; bool stray; int64_t stray_id; } lk_stamp_t;
static int lk_stamp_cb(void *ud, const db_manifest_row_t *r) {
    lk_stamp_t *s = ud;
    const int64_t *p = bsearch(&r->id, s->ids, s->n, sizeof(*s->ids), cmp_i64);
    if (!p) {
        s->stray = true;
        s->stray_id = r->id;
        return 1;
    }
    size_t k = (size_t)(p - s->ids);
    if (s->found[k]) return 0;
    s->found[k] = true;
    s->has_state[k] = r->has_state;
    s->gen[k] = r->stamp_gen;
    s->at[k] = r->stamp_time;
    return 0;
}

/* The answers of the names qn[0..nq) from the zones in x->zones (what find_zones_in() gave for their candidates, the longest name first; a zone that is not an ancestor of a
 * name is skipped for that name): for each name the first zone that is an ancestor, has a type and name the pass offers and is mapped to this view (the rule of apply_mapping()),
 * if it is a primary one, with the stamp of its manifest row (a zone that is gone by now is no answer).  Before 0.7 every name asked for the mapping of each candidate and for the
 * stamp of its answer on its own (PostgreSQL: four statements, ten round trips for a lookup); now the mapping of every candidate of all the names is one statement
 * (batch_mapped(), DB_IN_MAX zones each) and the stamps of all the answers one more (manifest_in()), in the same snapshot, so the answers are the same.  0, or an EXIT_* status
 * (a database error: no answer is sent). */
static bool zinfo_type_bad(const zinfo_t *z) { return z->bad && !z->type; }      /* (what it is cannot be read: it encloses the name, and nobody can say whether it answers) */
static int lookup_pick(ctx_t *x, const db_schema_info_t *si, const char *const *qn, size_t nq, lk_pick_t *pk) {
    for (size_t q = 0; q < nq; q++) memset(&pk[q], 0, sizeof(pk[q]));
    zinfo_t **zs = malloc((x->nz ? x->nz : 1) * sizeof(*zs));
    bool *mapped = malloc((x->nz ? x->nz : 1) * sizeof(*mapped));
    int64_t *ids = malloc((nq ? nq : 1) * sizeof(*ids));
    lk_stamp_t *s = malloc(sizeof(*s));
    int ret = 0;
    if (!zs || !mapped || !ids || !s) {
        lg(LOG_ERR, "out of memory");
        x->oom = true;
        ret = EXIT_ERROR;
        goto out;
    }
    for (size_t i = 0; i < x->nz; i++) {                      /* the candidates: zones the pass offers that are an ancestor of at least one of the names */
        zinfo_t *z = &x->zones[i];
        zs[i] = NULL;
        if ((zone_type_reason(z->type) && !zinfo_type_bad(z)) || !z->canon) continue;
        for (size_t q = 0; q < nq && !zs[i]; q++)
            if (domain_name_is_at_or_below(qn[q], z->canon)) zs[i] = z;
    }
    if ((ret = batch_mapped(x, si, zs, x->nz, mapped)) != 0) goto out;
    size_t nid = 0;
    for (size_t q = 0; q < nq; q++) {
        for (size_t i = 0; i < x->nz; i++) {                  /* (the longest name first) */
            const zinfo_t *z = zs[i];
            if (!z || !mapped[i] || !domain_name_is_at_or_below(qn[q], z->canon)) continue;     /* (no candidate, not this view's, or no ancestor of this name: the next one) */
            if (zinfo_type_bad(z)) {                          /* (the closest zone: no answer for this name, and the other names of the batch are asked for one by one) */
                data_note(x, DB_ERR_DATA);
                clean_reason(z->bad, x->errtext, sizeof(x->errtext));
                if (x->verdict) lg_refused(x->ref_vname, z->canon, z->bad);
                ret = EXIT_ERROR;
                goto out;
            }
            if (zone_sec_kind(z->type) == KDB_ZK_PRIMARY) {
                pk[q].z = z;
                ids[nid++] = z->id;
            }
            break;
        }
    }
    if (!si->has_zone_state || !si->has_changes || nid == 0) goto out;      /* (no stamps without the change log: they do not move, store_view(); the serial is sent) */
    qsort(ids, nid, sizeof(ids[0]), cmp_i64);                /* the stamps: from the manifest rows of the ids */
    size_t u = 1;
    for (size_t i = 1; i < nid; i++)
        if (ids[i] != ids[u - 1]) ids[u++] = ids[i];
    for (size_t pos = 0; pos < u && ret == 0; pos += DB_IN_MAX) {
        const size_t k = u - pos > DB_IN_MAX ? DB_IN_MAX : u - pos;
        memset(s, 0, sizeof(*s));
        s->ids = ids + pos;
        s->n = k;
        int rc = 0;
        if (x->drv->manifest_in) {
            rc = x->drv->manifest_in(x->conn, ids + pos, k, lk_stamp_cb, s);
        } else {
            for (size_t j = 0; j < k && rc == 0; j++) {
                st_look_t l;
                if ((rc = st_lookup(x, ids[pos + j], &l)) == 0 && l.found) {
                    s->found[j] = true;
                    s->has_state[j] = l.has_state;
                    s->gen[j] = l.gen;
                    s->at[j] = l.at;
                }
            }
        }
        if (s->stray) {
            lg(LOG_ERR, "reading the version of a zone: the result has a row of domain id %lld, which was not asked for", (long long)s->stray_id);
            snprintf(x->errtext, sizeof(x->errtext), "reading the version of a zone: the result has a row of domain id %lld, which was not asked for", (long long)s->stray_id);
            ret = EXIT_ERROR;
            break;
        }
        if (rc != 0) {
            ret = db_err(x, rc, "reading the version of a zone");
            break;
        }
        for (size_t q = 0; q < nq; q++) {
            const int64_t *p = pk[q].z ? bsearch(&pk[q].z->id, ids + pos, k, sizeof(ids[0]), cmp_i64) : NULL;
            if (!p) continue;
            const size_t j = (size_t)(p - (ids + pos));
            if (!s->found[j]) {
                pk[q].z = NULL;                               /* (a zone that is gone by now) */
                continue;
            }
            pk[q].stamped = s->has_state[j];
            pk[q].gen = s->gen[j];
            pk[q].at = s->at[j];
            if (pk[q].z && pk[q].stamped && zinfo_is_producer(pk[q].z)) {      /* 0.8 A10: the member list is in the stamp of a catalog */
                uint64_t ms = 0;
                const int pr = producer_stamp(x, pk[q].z->id, pk[q].z->name, &ms);
                if (pr != 0) {
                    ret = pr;
                    break;
                }
                pk[q].gen ^= ms;
            }
        }
    }
out:
    free(zs);
    free(mapped);
    free(ids);
    free(s);
    return ret;
}

static int lookup_send_pick(ctx_t *x, const lk_pick_t *p) {
    const zinfo_t *z = p->z;
    if (!z) return lookup_send(x, NULL, 0, 0, false, 0, 0, false, 0);
    uint32_t serial = z->serial;
    if (!p->stamped && z->has_serial && zinfo_is_producer(z)) {            /* 0.8 A10: no stamp: the entry carries the serial of the catalog */
        const int pr = producer_entry_serial(x, z, &serial);
        if (pr != 0) return pr;
    }
    return lookup_send(x, z->canon, z->id, zone_sec_kind(z->type), p->stamped, p->gen, p->at, !p->stamped && z->has_serial, serial);
}

static int lookup_run(ctx_t *x, const db_schema_info_t *si, const char *qname) {
    const char *names[DB_LOOKUP_MAX];
    size_t n = lookup_names(qname, names, DB_LOOKUP_MAX);
    if (n == 0) return lookup_send(x, NULL, 0, 0, false, 0, 0, false, 0);
    x->only_name = NULL;                                    /* (zone_cb() keeps every row) */
    int rc = x->drv->find_zones_in(x->conn, names, n, zone_cb, x);
    if (rc != 0) return x->oom ? EXIT_ERROR : db_err(x, rc, "looking up the zone of a name");
    lk_pick_t pk;
    if ((rc = lookup_pick(x, si, &qname, 1, &pk)) != 0) return rc;
    return lookup_send_pick(x, &pk);
}

/* 0.7: the lookups of a batch (x->fb, lookup): the candidates of all of them in ONE find_zones_in() (fetch_batch() took at most DB_LOOKUP_MAX names together), the answers of all of
 * them from the zones that came back (lookup_pick()), then sent in the order of the requests.  A request that has its LOOKUP_RESULT is done; for one whose zone was found the zone is kept
 * for the body that follows a KDB_FETCH_LOOKUP_FULL.  0, or an EXIT_* status (the requests that are not done are failed by the caller; a database error fails all of them). */
static int lookup_batch(ctx_t *x, const db_schema_info_t *si) {
    struct fbatch *fb = x->fb;
    const char *names[DB_LOOKUP_MAX];
    size_t n = 0;
    for (size_t i = 0; i < fb->n; i++) n += lookup_names(fb->rq[i].zone, names + n, DB_LOOKUP_MAX - n);
    x->only_name = NULL;                                    /* (zone_cb() keeps every row) */
    if (n > 0) {
        int rc = x->drv->find_zones_in(x->conn, names, n, zone_cb, x);
        if (rc != 0) return x->oom ? EXIT_ERROR : db_err(x, rc, "looking up the zone of a name");
    }
    const char *qn[FB_MAX];
    lk_pick_t pk[FB_MAX];
    for (size_t i = 0; i < fb->n; i++) qn[i] = fb->rq[i].zone;
    int rc = lookup_pick(x, si, qn, fb->n, pk);
    if (rc != 0) return rc;
    for (size_t i = 0; i < fb->n; i++) {
        x->fetch_req = fb->rq[i].id;
        x->lk_found = false;
        if ((rc = lookup_send_pick(x, &pk[i])) != 0) return rc;
        fb->done[i] = true;
        fb->lk_found[i] = x->lk_found;
        if (x->lk_found) {
            fb->lk_id[i] = x->lk_id;
            snprintf(fb->lk_name[i], sizeof(fb->lk_name[i]), "%s", x->lk_name);
        }
    }
    return 0;
}

/* the zone of the batch's request i, or NULL */
static zinfo_t *fb_zone_of(ctx_t *x, size_t i) {
    for (size_t j = 0; j < x->nz; j++)
        if (x->zones[j].name && names_equal(x->zones[j].name, x->fb->rq[i].zone)) return &x->zones[j];
    return NULL;
}

/* 0.7: the bodies of a batch (x->fb, not lookup).  The zones of the requests come from ONE find_zones_in() (one find_zone() for a name it did not give back: the other capitalisation of PostgreSQL, a zone that is
 * not there); every request is then checked as a single one is (the zone is there and mapped to the view, it is the domain id the Backend has), and the ones that cannot be read are answered with ZONE_FAILED
 * here.  The zones that are left are in x->zones in ascending id order (the order the readers of several zones want), `want` and `bidx` set.  0, or an EXIT_* status. */
static int fetch_resolve(ctx_t *x, const db_schema_info_t *si) {
    struct fbatch *fb = x->fb;
    const char *names[FB_MAX];
    for (size_t i = 0; i < fb->n; i++) names[i] = fb->rq[i].zone;
    x->only_name = NULL;                                    /* (zone_cb() keeps every row) */
    int rc = x->drv->find_zones_in ? x->drv->find_zones_in(x->conn, names, fb->n, zone_cb, x) : 0;
    if (rc != 0) return x->oom ? EXIT_ERROR : db_err(x, rc, "reading the zone list");
    const char *miss[FB_MAX];
    size_t nmiss = 0;
    const bool batched = x->drv->find_zones_in && x->drv->find_zones_nocase_in;
    for (size_t i = 0; i < fb->n; i++)
        if (fb->rq[i].zone[0] && !fb_zone_of(x, i)) miss[nmiss++] = fb->rq[i].zone;
    if (nmiss > 0 && batched) {
        /* 0.7: the names find_zones_in() did not give back, compared as find_zone() compares them, in ONE statement (PostgreSQL: one scan of domains with lower() for all of them, not
         * one each); fb_zone_of() then takes, as find_zone() did, the lowest id of the names that equal the request's.  (An empty name, which the IN calls leave out, is asked of find_zone().) */
        _Static_assert(FB_MAX <= DB_LOOKUP_MAX, "the names of a batch are one find_zones_nocase_in()");
        rc = x->drv->find_zones_nocase_in(x->conn, miss, nmiss, zone_cb, x);
        if (rc != 0) return x->oom ? EXIT_ERROR : db_err(x, rc, "reading the zone list");
    }
    for (size_t i = 0; i < fb->n; i++) {
        if (fb_zone_of(x, i) || (batched && fb->rq[i].zone[0])) continue;
        const size_t before = x->nz;
        x->only_name = fb->rq[i].zone;
        rc = x->drv->find_zone(x->conn, fb->rq[i].zone, zone_cb, x);
        x->only_name = NULL;
        if (rc == DB_STOPPED && x->nz == before + 1 && !x->oom) rc = 0;     /* the one zone was found */
        if (rc != 0) return x->oom ? EXIT_ERROR : db_err(x, rc, "reading the zone list");
    }
    qsort(x->zones, x->nz, sizeof(*x->zones), cmp_zinfo_id);
    zinfo_t *zs[FB_MAX];
    bool mapped[FB_MAX];
    for (size_t i = 0; i < fb->n; i++) zs[i] = fb_zone_of(x, i);
    if ((rc = batch_mapped(x, si, zs, fb->n, mapped)) != 0) return rc;
    for (size_t i = 0; i < fb->n; i++) {
        zinfo_t *z = zs[i];
        char why[300];
        why[0] = '\0';
        if (!z || !mapped[i] || z->bidx)
            snprintf(why, sizeof(why), "the zone is not in the database%s", x->map_view ? " (or not mapped to this view)" : "");
        else if (fb->rq[i].source_id > 0 && z->id != fb->rq[i].source_id)
            snprintf(why, sizeof(why), "the name is domain id %lld now, not %lld: the zone was renamed or created again", (long long)z->id, (long long)fb->rq[i].source_id);
        if (why[0]) {
            fb->done[i] = true;
            if (fetch_fail(x, &fb->rq[i], why) != 0) {
                x->io_error = true;
                return EXIT_ERROR;
            }
            continue;
        }
        z->want = true;
        z->bidx = (uint32_t)i + 1;
        if (fb->rq[i].has_serial && zinfo_is_producer(z)) {                  /* 0.8 A10 */
            z->g_ok = true;
            z->g_serial = fb->rq[i].have_serial;
        }
    }
    return 0;
}

static int run_view_once(ctx_t *x, const db_source_t *src, const char *only_zone, bool whole) {
    ctx_view_reset(x);
    x->only_name = only_zone;
    db_source_t rsrc = *src;                              /* a reader of many zones: a cell that is no value costs its own zone (a read of one zone, or of the zones of a fetch, says why it failed) */
    rsrc.bad_rows = x->fetch ? x->fetch_lookup : !only_zone;      /* (a lookup reads the zones of several names: a bad row of one says nothing of a closer one, lookup_pick()) */
    src = &rsrc;
    bool reused = false;
    dev_t fdev = 0;
    ino_t fino = 0;
    int rc = conn_for(x, src, &reused, &fdev, &fino);
    if (rc != 0) return rc;
    int status = EXIT_OK;
    gone_t *gone = NULL;
    size_t ngone = 0;
    bool have_seq = false;
    uint64_t new_seq = 0;
    db_schema_info_t si;
    memset(&si, 0, sizeof(si));
    bool snapped = false;
    if (reused && x->keep_si_ok && dns_mono_ms() - x->keep_si_at < FETCH_SCHEMA_RECHECK_MS) {
        /* the schema is the one the kept connection was checked against a moment ago: its first statement is the snapshot; when that fails the
         * connection went bad, and the path below opens a new one and checks it */
        si = x->keep_si;
        if (x->drv->begin_snapshot(x->conn) == 0) {
            snapped = true;
        } else {
            x->drv->close(x->conn);
            x->conn = NULL;
            if ((rc = conn_for(x, src, &reused, &fdev, &fino)) != 0) {
                status = rc;
                goto out;
            }
            memset(&si, 0, sizeof(si));
        }
    }
    if (!snapped) {
        x->keep_si_ok = false;
        rc = x->drv->check_schema(x->conn, &si);
        if (rc != 0 && reused) {                          /* a kept connection that went bad (the server restarted, ...): once more with a new one */
            x->drv->close(x->conn);
            x->conn = NULL;
            if ((rc = conn_for(x, src, &reused, &fdev, &fino)) != 0) {
                status = rc;
                goto out;
            }
            memset(&si, 0, sizeof(si));
            rc = x->drv->check_schema(x->conn, &si);
        }
        if (rc != 0) {
            status = db_err(x, rc, "schema");
            goto out;
        }
        if (x->fetch) {
            x->keep_si = si;
            x->keep_si_at = dns_mono_ms();
            x->keep_si_ok = true;
        }
        if ((rc = x->drv->begin_snapshot(x->conn)) != 0) {
            x->keep_si_ok = false;
            status = db_err(x, rc, "snapshot");
            goto out;
        }
    }
    x->has_ext = si.has_ext && x->drv->scan_ext;
    x->snap_open = true;
    /* the position of the change log in this snapshot, for the pool's workers to compare with (run_pool()); only a driver whose position is exact (SQLite3: the
     * highest seq; a PostgreSQL cursor is the xmin of the snapshot, which says nothing about commits in between) */
    x->pos_valid = x->nthreads > 1 && si.has_changes && x->drv->changes_max && !x->drv->changes_unsettled && x->drv->changes_max(x->conn, &x->pos_m) == 0;
    if (x->fb && x->fb->lookup) {                         /* 0.7: several lookups of names, read together */
        status = lookup_batch(x, &si);
        goto out_snap;
    }
    if (x->fetch && x->fetch_lookup) {                    /* 0.7: the zone that encloses a name, not a zone that is asked for by its name */
        status = lookup_run(x, &si, only_zone);
        goto out_snap;
    }
    /* B13: a one-zone request looks the zone up by name (index) instead of listing every zone of the source, so its cost does
     * not grow with the number of zones; a missing zone is the same empty result as before (nz == 0: a deletion in stream mode) */
    if (x->fb) {                                          /* 0.7: the bodies of several requests, read together: their zones are found, checked and sorted by id here */
        if ((rc = fetch_resolve(x, &si)) != 0) {
            status = rc;
            goto out_snap;
        }
        goto have_zones;
    }
    x->list_t0 = dns_mono_ms();
    rc = x->only_name && x->drv->find_zone ? x->drv->find_zone(x->conn, x->only_name, zone_cb, x) : x->drv->list_zones(x->conn, zone_cb, x);
    if (rc == DB_STOPPED && x->only_name && x->nz == 1 && !x->oom) rc = 0;     /* the one zone was found */
    if (rc != 0) {
        status = x->oom ? EXIT_ERROR : db_err(x, rc, "reading the zone list");
        if (x->oom) lg(LOG_ERR, "out of memory");
        goto out_snap;
    }
    x->one_found = only_zone && x->nz > 0;
    x->one_file = src->database_file;
    if ((rc = apply_mapping(x, &si)) != 0) {
        status = rc;
        goto out_snap;
    }
    if (!x->io && only_zone && x->nz == 0) {
        lg(LOG_ERR, "zone '%.200s' is not in the database%s", only_zone, x->map_view ? " (or not mapped to this view)" : "");
        status = EXIT_ERROR;
        goto out_snap;
    }
    if (x->fetch) {                                       /* D1a: the one zone that was asked for, whatever the Backend has */
        if (x->nz == 0) {
            snprintf(x->errtext, sizeof(x->errtext), "the zone is not in the database%s", x->map_view ? " (or not mapped to this view)" : "");
            x->verdict = true;
            status = EXIT_ERROR;
            goto out_snap;
        }
        if (x->fetch_source_id > 0 && x->zones[0].id != x->fetch_source_id) {      /* 0.7 WP7a: the Backend's zone is another domain now */
            snprintf(x->errtext, sizeof(x->errtext), "the name is domain id %lld now, not %lld: the zone was renamed or created again",
                     (long long)x->zones[0].id, (long long)x->fetch_source_id);
            x->verdict = true;
            status = EXIT_ERROR;
            goto out_snap;
        }
        x->zones[0].want = true;
        if (x->fetch_has_serial && zinfo_is_producer(&x->zones[0])) {      /* 0.8 A10: the catalog goes on from the serial the Backend has */
            x->zones[0].g_ok = true;
            x->zones[0].g_serial = x->fetch_have_serial;
        }
        if (x->fetch_summary && zone_sec_kind(x->zones[0].type) == KDB_ZK_PRIMARY) {      /* no records: serial, SOA timers, presigned (a secondary has no records anyway) */
            status = fetch_summary(x, &si);
            goto out_snap;
        }
    }
    if (x->io && !x->fetch && x->store_proto) {         /* 0.7 WP7a: a one-zone reload, or a source without karidns_zone_state: the zone list as store messages */
        status = st_emit_listed(x, &si, only_zone);
        goto out_snap;
    }
    if (x->io && !x->fetch) {
        const int pr = plan_diff(x, &si, only_zone, &gone, &ngone, &have_seq, &new_seq);
#ifdef KARIDNS_TEST_EVICT
        test_pause("KARIDNS_TEST_PLAN_PAUSE");
#endif
        if (pr == -2) {                                      /* (0.7 signer-wait: the signer's state could not be read; the zones are not sent without knowing) */
            status = db_err(x, x->st.dberr, "reading the signer's state (karidns_signer_state, X-KARIDNS-SIGNER)");
            goto out_snap;
        }
        if (pr == -3) {                                      /* (a one-zone request: not deleted, x->errtext says why) */
            status = EXIT_ERROR;
            goto out_snap;
        }
        if (pr == -4) {                                      /* (0.8 A10: the catalogs the changes touch could not be found out: x->st.dberr is the status) */
            status = x->st.dberr;
            goto out_snap;
        }
        if (pr != 0) {
            if (!x->io_error) lg(LOG_ERR, "out of memory");
            status = EXIT_ERROR;
            goto out_snap;
        }
        if (have_seq && new_seq > x->change_seq) x->change_seq = new_seq;   /* BATCH_BEGIN says how far the log was read */
    }
have_zones:
    /* 0.7 signer-wait: a body that the fetch stream reads is the version in the database now, which may be newer than the one the Backend asked for (a zone edited since the entry): one of a zone
     * that waits for the signer in this snapshot (the snapshot the body is read in) is marked, and the Backend does not let it replace a signed version (db_store_fetch_hold()) */
    if (x->fetch && x->fetch_sigw && x->nz) {
        int64_t *fids = malloc(x->nz * sizeof(*fids));
        bool *fs = malloc(x->nz * 3 * sizeof(*fs));
        rc = fids && fs ? 0 : SIGW_OOM;
        for (size_t i = 0; rc == 0 && i < x->nz; i++) fids[i] = x->zones[i].id;
        if (rc == 0) rc = signer_state_of(x, fids, x->nz, false, fs, fs + x->nz, fs + 2 * x->nz);
        for (size_t i = 0; rc == 0 && i < x->nz; i++)
            x->zones[i].sigwait = fs[i] && fs[2 * x->nz + i];
        free(fids);
        free(fs);
        if (rc != 0) {                                    /* (not known: the body does not go out unmarked) */
            if (rc == SIGW_OOM) {
                lg(LOG_ERR, "out of memory");
                x->oom = true;
                status = EXIT_ERROR;
            } else {
                status = db_err(x, rc, "reading the signer's state");
            }
            goto out_snap;
        }
    }
    /* the zones to read, in zones[] order; the others (the diff says nothing happened to them) are only counted */
    x->wl = malloc((x->nz ? x->nz : 1) * sizeof(*x->wl));
    if (!x->wl) {
        lg(LOG_ERR, "out of memory");
        status = EXIT_ERROR;
        goto out_snap;
    }
    for (size_t i = 0; i < x->nz; i++)
        if (!x->io || x->zones[i].want) x->wl[x->nwl++] = i;
    size_t n_want = x->nwl;
    if (x->io) x->n_unchanged += (uint32_t)(x->nz - n_want);
    if (!(x->io && n_want == 0 && ngone == 0)) {         /* otherwise: nothing to read, nothing to delete */
        /* bulk scan (every record of the source in domain_id order, the unwanted zones skipped) or one query per zone */
        bool bulk = !only_zone;
        if (x->io && only_zone == NULL)
            bulk = n_want > 0 && (uint64_t)n_want * 100 >= (uint64_t)x->nz * (uint64_t)(x->bulk_threshold >= 0 ? x->bulk_threshold : 25);
        if (x->fb) bulk = false;                          /* (a batch reads the zones it asked for, never the table) */
        if ((rc = load_keys(x, bulk)) != 0) {
            status = x->oom ? EXIT_ERROR : db_err(x, rc, "reading metadata");
            if (x->oom) lg(LOG_ERR, "out of memory");
            goto out_snap;
        }
        if (n_want > 0 && si.has_profiles && x->drv->scan_profiles) {                  /* B7a: the profiles, in this snapshot, before any zone is converted */
            rc = x->drv->scan_profiles(x->conn, prof_cb, x);
            if (rc != 0) {
                status = x->prof_oom ? EXIT_ERROR : db_err(x, rc, "reading karidns_profiles");
                if (x->prof_oom) lg(LOG_ERR, "out of memory");
                goto out_snap;
            }
        }
        if (x->dir_only && n_want > 0 && (rc = apex_gather(x)) != 0) {            /* D1a step 6: the apex of the summaries */
            status = rc;
            goto out_snap;
        }
        if (bulk && n_want > 0) {
            if ((rc = x->drv->scan_metadata(x->conn, NULL, meta_cb, &x->meta)) != 0) {
                status = x->meta.oom ? EXIT_ERROR : db_err(x, rc, "reading metadata");
                if (x->meta.oom) lg(LOG_ERR, "out of memory");
                goto out_snap;
            }
            bool any_rows = false;                            /* D1a milestone 4: nothing but summaries to send: no tags to read */
            for (size_t i = 0; i < x->nwl && !any_rows; i++) any_rows = !zinfo_no_rows(&x->zones[x->wl[i]]);
            if (x->has_ext && any_rows && (rc = eset_load(x->drv, x->conn, NULL, &x->ext)) != 0) {
                status = x->ext.oom ? EXIT_ERROR : db_err(x, rc, "reading the tags and tinydns attributes");
                if (x->ext.oom) lg(LOG_ERR, "out of memory");
                goto out_snap;
            }
        }
        if (!x->io || n_want > 0 || ngone > 0) {
            if (send_simple_header(x) != 0) {
                lg(LOG_ERR, "cannot write the output: %s", strerror(errno));
                status = EXIT_ERROR;
                goto out_snap;
            }
        }
        int fatal = 0;
        if (n_want > 0) {
            int st = producers_load(x);                      /* 0.8 A10: the catalogs, read here (the conversion cannot ask the database while a scan of its connection is open) */
            if (st != 0) {
                status = st;
                goto out_snap;
            }
            st = run_zones(x, src, bulk, n_want);
            producers_free(x);
            if (st == TK_FATAL) {
                fatal = 1;
            } else if (st == TK_AGAIN) {                     /* nothing was committed: run_view() reads the source again */
                status = EXIT_AGAIN;
                goto out_snap;
            } else if (st != 0) {
                status = st;
                goto out_snap;
            }
        }
        for (size_t i = 0; i < ngone && !fatal; i++)
            if (send_delete(x, &gone[i]) != 0) fatal = 1;
        if (fatal || x->io_error || x->oom) {
            if (g_stop && !x->io_error && !x->oom) {         /* B13: told to stop (the caller ends the load); nothing went wrong */
                status = EXIT_ERROR;
                goto out_snap;
            }
            if (x->oom) lg(LOG_ERR, "out of memory");
            else lg(LOG_ERR, "cannot write the output: %s", strerror(errno));
            status = EXIT_ERROR;
            goto out_snap;
        }
        if (whole && send_batch_end(x) != 0) {
            lg(LOG_ERR, "cannot write the output: %s", strerror(errno));
            status = EXIT_ERROR;
            goto out_snap;
        }
        if (x->n_failed || x->n_unwritten) status = EXIT_ZONES_FAILED;
    }
    if (x->io && have_seq && !only_zone) {                /* a complete load of this source: the log is read up to here */
        vstate_t *vs = &x->io->vst[x->vslot];
        if (x->plan_pos_ok && x->plan_pos.cursor == new_seq) {        /* what the read of this load delivered, for the next one (F-50) */
            vs->seq = new_seq;
            vs->seq_valid = true;
            vs->chpos = x->plan_pos;
        } else {
            vs_cursor(vs, new_seq, true);
        }
        memcpy(vs->pepoch, x->plan_epoch, sizeof(vs->pepoch));
    }
out_snap:
    x->snap_open = false;
    x->drv->end_snapshot(x->conn);
out:
    free(gone);
    /* a fetch worker keeps the connection for the next request (a statement that failed on it is retried with a new one, above), unless the
     * stream or the memory is gone */
    if (x->conn && x->fetch && !x->io_error && !x->oom && keep_key_of(src, x->keep_key, sizeof(x->keep_key))) {
        x->keep = x->conn;
        x->keep_drv = x->drv;
        x->keep_dev = fdev;
        x->keep_ino = fino;
    } else if (x->conn) {
        x->drv->close(x->conn);
    }
    x->conn = NULL;
    return status;
}

/* One source, read as run_view_once() does, again while the loader threads found that a commit came in between the main thread's snapshot and
 * theirs (run_pool(): the change log position of their snapshot is not the main thread's).  The zone list, the metadata and the keys are the
 * main thread's and the rows are the workers', so such a source would give zones that mix two commits.  Nothing of the failed reading was
 * committed (the workers look before they read a zone), so it is read from the start; the counters it touched are put back.  The last of
 * POOL_SNAPSHOT_TRIES readings goes on whatever the position says (a source that is written all the time), and says so. */
static int run_view(ctx_t *x, const db_source_t *src, const char *only_zone, bool whole) {
    for (int attempt = 1;; attempt++) {
        const uint32_t n_zones = x->n_zones, n_failed = x->n_failed, n_unwritten = x->n_unwritten, n_unchanged = x->n_unchanged, n_deleted = x->n_deleted,
                       n_read = x->n_read;
        x->pool_retry_ok = attempt < POOL_SNAPSHOT_TRIES;
        int st = run_view_once(x, src, only_zone, whole);
        if (st != EXIT_AGAIN) return st;
        x->n_zones = n_zones; x->n_failed = n_failed; x->n_unwritten = n_unwritten; x->n_unchanged = n_unchanged; x->n_deleted = n_deleted; x->n_read = n_read;
        lg(LOG_NOTICE, "the database changed while the loader threads started their snapshots; reading the source again (%d of %d)", attempt, POOL_SNAPSHOT_TRIES);
    }
}

/* The whole dump.  Returns an exit status. */
static int run_dump(ctx_t *x, const db_source_t *src, const char *only_zone) {
    return run_view(x, src, only_zone, true);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* --check: `karicheck db` (B12, beta design 7.2)                                                                 */
/* ------------------------------------------------------------------------------------------------------------- */

/* The checks of one database, read only (the connection is query_only / READ ONLY, nothing is written, no status row, no LISTEN) and
 * through the same functions as the production load: the same driver calls and the same reader (convert_zone() above is the one the
 * production load runs), so a zone that --check accepts is a zone the loader sends, and the other way round.  The lines it writes are
 * the check protocol (dns_db_checkproto.h): karicheck prints them and applies the part that needs the configuration (settings text,
 * keys, acl-ceiling, views, the zones of karidns.conf).
 *
 * Rights: the process runs with the rights of whoever started it.  karicheck, when it is run as root, drops to loader-user /
 * loader-group before it executes this program (D-B12-1), so the check reads the source the way the loader of karidns does. */

static const char *chk_me(char *buf, size_t cap) {
    struct passwd *pw = getpwuid(geteuid());
    snprintf(buf, cap, "%s (uid %u)", pw ? pw->pw_name : "?", (unsigned)geteuid());
    return buf;
}

/* access() with the effective user, the one the messages name (chk_me()) and the one that opens the files */
static int eacc(const char *path, int mode) {
    return faccessat(AT_FDCWD, path, mode, AT_EACCESS);
}

/* Can this user use `path`?  If not, say which file or directory lacks which permission.  rw: SQLite3 (the file is opened
 * O_RDONLY and needs no write permission, but a WAL reader writes the -wal and -shm files next to it). */
static bool chk_path_access(const char *what, const char *path, bool rw) {
    char me[160];
    struct stat st;
    if (stat(path, &st) != 0) {
        int e = errno;
        if (e == EACCES) {
            /* the directory (from the top) that cannot be searched: the first prefix that cannot be stat()ed is the one below it */
            char prefix[PATH_MAX];
            snprintf(prefix, sizeof(prefix), "%s", path);
            for (size_t i = 1; prefix[i]; i++) {
                if (prefix[i] != '/') continue;
                prefix[i] = '\0';
                struct stat ds;
                if (stat(prefix, &ds) != 0 || eacc(prefix, X_OK) != 0) {
                    if (stat(prefix, &ds) == 0)
                        chk_linef('E', "cannot reach %s '%s': the user %s has no search (x) permission on the directory '%s' (mode %04o, owner uid %u, group gid %u)",
                                  what, path, chk_me(me, sizeof(me)), prefix, (unsigned)(ds.st_mode & 07777), (unsigned)ds.st_uid, (unsigned)ds.st_gid);
                    else
                        chk_linef('E', "cannot reach %s '%s': the user %s cannot use the directory '%s' (%s)", what, path, chk_me(me, sizeof(me)), prefix,
                                  strerror(errno));
                    return false;
                }
                prefix[i] = '/';
            }
        }
        if (e == EACCES) chk_linef('E', "cannot reach %s '%s': permission denied for the user %s", what, path, chk_me(me, sizeof(me)));
        else chk_linef('E', "%s '%s': %s", what, path, strerror(e));
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        chk_linef('E', "%s '%s' is not a regular file", what, path);
        return false;
    }
    if (eacc(path, R_OK) != 0) {
        chk_linef('E', "%s '%s' is not readable by the user %s: it needs read permission (mode %04o, owner uid %u, group gid %u)", what, path,
                  chk_me(me, sizeof(me)), (unsigned)(st.st_mode & 07777), (unsigned)st.st_uid, (unsigned)st.st_gid);
        return false;
    }
    if (strcmp(what, "conninfo-file") == 0) {          /* what the PostgreSQL driver demands before it reads the file (it may hold a password) */
        if (st.st_uid != geteuid()) {
            chk_linef('E', "%s '%s' is owned by uid %u; the loader refuses it unless it is owned by the user it runs as, %s", what, path, (unsigned)st.st_uid,
                      chk_me(me, sizeof(me)));
            return false;
        }
        if ((st.st_mode & 07777) != 0600 && (st.st_mode & 07777) != 0400) {
            chk_linef('E', "%s '%s' has mode %04o; the loader requires 0600 or 0400 (it may hold a password)", what, path, (unsigned)(st.st_mode & 07777));
            return false;
        }
    }
    if (rw) {                                           /* the -wal / -shm files live next to the database */
        char dir[PATH_MAX], shm[PATH_MAX + 8], wal[PATH_MAX + 8];
        snprintf(dir, sizeof(dir), "%s", path);
        char *s = strrchr(dir, '/');
        if (s) *(s == dir ? s + 1 : s) = '\0';
        else snprintf(dir, sizeof(dir), ".");
        snprintf(shm, sizeof(shm), "%s-shm", path);
        snprintf(wal, sizeof(wal), "%s-wal", path);
        if (eacc(dir, W_OK) != 0 && (eacc(shm, W_OK) != 0 || eacc(wal, W_OK) != 0)) {
            chk_linef('E', "the directory '%s' of the database file is not writable by the user %s, and '%s' / '%s' do not both exist and are writable: a reader "
                           "in WAL mode needs the -shm and -wal files (the directory needs write permission, or both files must exist and be writable)", dir,
                      chk_me(me, sizeof(me)), shm, wal);
            return false;
        }
    }
    return true;
}

static int chk_map_cb(void *ud, int64_t did, const char *vn) {
    ctx_t *x = ud;
    if (!vn) return zinfo_note_bad(zinfo_by_id(x, did), x->drv->errmsg(x->conn)) ? 0 : (x->oom = true);
    if (x->chk_nmap >= x->chk_cmap) {
        size_t nc = x->chk_cmap ? x->chk_cmap * 2 : 256;
        struct chk_map *nm = realloc(x->chk_map, nc * sizeof(*nm));
        if (!nm) return x->oom = true;
        x->chk_map = nm;
        x->chk_cmap = nc;
    }
    x->chk_map[x->chk_nmap].did = did;
    x->chk_map[x->chk_nmap].view = strdup(vn);
    if (!x->chk_map[x->chk_nmap].view) return x->oom = true;
    x->chk_nmap++;
    return 0;
}

static void chk_driver_sink(void *ud, char level, const char *text) {
    (void)ud;
    chk_line(level, text);
}

/* domains.catalog (PowerDNS catalog zones): the column names the PRODUCER zone a member belongs to (0.8 A10: the catalog is made from it, see the catalog producer above).  A name that is no PRODUCER
 * zone of this database makes no catalog, so it is only worth a warning. */
static void chk_catalogs(ctx_t *x) {
    struct { char name[DNS_NAME_TEXT_SIZE]; bool ok; } seen[64];
    size_t nseen = 0;
    for (size_t i = 0; i < x->nz && i < x->chk_ncat; i++) {
        const char *cat = x->chk_cat[i];
        if (!cat || !*cat) continue;
        bool upper = false;
        for (const char *p = cat; *p; p++) upper |= *p >= 'A' && *p <= 'Z';
        if (upper) {                                          /* Q1: the members are found by the lower-case name (the index of `catalog` is used, no lower()) */
            char canon[DNS_NAME_TEXT_SIZE];
            snprintf(g_chk_zone, sizeof(g_chk_zone), "%s", x->zones[i].name && pdns_canonical_zone_name(x->zones[i].name, canon) ? canon : (x->zones[i].name ? x->zones[i].name : ""));
            g_chk_id = x->zones[i].id;
            char t[400];
            snprintf(t, sizeof(t), "domains.catalog '%.200s' has upper-case letters: a catalog zone made from the database lists a zone by the lower-case value only, so this zone is not listed (write the value in lower case)", cat);
            chk_line_coded('W', DC_DB_CATALOG_CASE, t);
            continue;
        }
        bool ok = false, known = false;
        for (size_t k = 0; k < nseen && !known; k++)
            if (strcasecmp(seen[k].name, cat) == 0) {
                known = true;
                ok = seen[k].ok;
            }
        if (!known) {
            for (size_t j = 0; j < x->nz; j++)
                if (x->zones[j].name && names_equal(x->zones[j].name, cat) && x->zones[j].type && strcasecmp(x->zones[j].type, "PRODUCER") == 0) ok = true;
            if (nseen < sizeof(seen) / sizeof(seen[0]) && strlen(cat) < sizeof(seen[0].name)) {
                snprintf(seen[nseen].name, sizeof(seen[0].name), "%s", cat);
                seen[nseen++].ok = ok;
            }
        }
        if (ok) continue;
        char canon[DNS_NAME_TEXT_SIZE];
        snprintf(g_chk_zone, sizeof(g_chk_zone), "%s", x->zones[i].name && pdns_canonical_zone_name(x->zones[i].name, canon) ? canon : (x->zones[i].name ? x->zones[i].name : ""));
        g_chk_id = x->zones[i].id;
        chk_linef('W', "domains.catalog names '%.200s', which is not a PRODUCER zone of this database (no catalog zone is made for it; the zone is served as it is)", cat);
    }
    g_chk_zone[0] = '\0';
    g_chk_id = 0;
}

/* Two domains rows of one source whose names differ only in case ('Example.test' and 'example.test').  PowerDNS stores names in lower
 * case, so this is not supported: the pgsql find_zone (one-zone reads: reload requests, auto reload) matches the indexed name exactly
 * first and falls back to lower() only when that finds nothing, so it can pick another row than the full read does.  Warn instead of
 * making find_zone slower (the finding is about the source, not one zone: it is shown for every view).  The names are compared as names_equal() does (one trailing dot ignored). */
static _Thread_local const zinfo_t *g_dup_zones;       /* (thread local: a fetch worker may check too) */
static int dup_name_cmp(const void *pa, const void *pb) {
    const char *a = g_dup_zones[*(const size_t *)pa].name, *b = g_dup_zones[*(const size_t *)pb].name;
    if (!a) a = "";                                     /* domains.name is NOT NULL; a total order all the same */
    if (!b) b = "";
    size_t la = strlen(a), lb = strlen(b);
    if (la > 1) la = dns_name_len_no_root(a, la);
    if (lb > 1) lb = dns_name_len_no_root(b, lb);
    size_t n = la < lb ? la : lb;
    int c = strncasecmp(a, b, n);
    if (c != 0) return c;
    return la < lb ? -1 : la > lb;
}

static void chk_case_duplicates(ctx_t *x) {
    if (x->nz < 2) return;
    size_t *ix = malloc(x->nz * sizeof(*ix));
    if (!ix) return;                                    /* a diagnostic only: out of memory is reported by the real work that follows */
    for (size_t i = 0; i < x->nz; i++) ix[i] = i;
    g_dup_zones = x->zones;
    qsort(ix, x->nz, sizeof(*ix), dup_name_cmp);
    unsigned shown = 0, total = 0;
    for (size_t i = 1; i < x->nz; i++) {
        const zinfo_t *a = &x->zones[ix[i - 1]], *b = &x->zones[ix[i]];
        if (!a->name || !b->name || !names_equal(a->name, b->name)) continue;
        total++;
        if (shown >= 20) continue;
        shown++;
        chk_linef('W', "domains.id %lld ('%.100s') and domains.id %lld ('%.100s') have names that differ only in case; this is not supported (PowerDNS "
                       "stores names in lower case): a full read and a one-zone read (reload request, auto reload) may pick different rows",
                  (long long)a->id, a->name, (long long)b->id, b->name);
    }
    if (total > shown) chk_linef('W', "%u more pairs of domains names differ only in case (the first %u are listed)", total - shown, shown);
    free(ix);
}

/* --state-file with --check (D1a step 7): the loader writes PATH.tmp in the directory of PATH and renames it, and reads PATH at its start */
static void chk_state_file(const char *path) {
    char dir[PATH_MAX], me[160], why[200];
    snprintf(dir, sizeof(dir), "%s", path);
    char *sl = strrchr(dir, '/');
    if (sl) *(sl == dir ? sl + 1 : sl) = '\0';
    else snprintf(dir, sizeof(dir), ".");
    struct stat st;
    if (stat(dir, &st) != 0) {
        chk_linef('E', "state file '%s': the directory '%s': %s", path, dir, strerror(errno));
        return;
    }
    if (!S_ISDIR(st.st_mode)) {
        chk_linef('E', "state file '%s': '%s' is not a directory", path, dir);
        return;
    }
    if (eacc(dir, W_OK | X_OK) != 0)
        chk_linef('E', "state file '%s': the user %s cannot write in the directory '%s' (mode %04o, owner uid %u): the loader writes '%s.tmp' there and renames it",
                  path, chk_me(me, sizeof(me)), dir, (unsigned)(st.st_mode & 07777), (unsigned)st.st_uid, path);
    else if ((st.st_mode & S_IWOTH) && !(st.st_mode & S_ISVTX))
        chk_linef('W', "state file '%s': the directory '%s' is writable by everyone; anybody could replace the hot list the Backend warms from", path, dir);
    kdb_hotl_t l;
    kdb_hotl_init(&l);
    int rc = kdb_hotl_file_read(path, &l, why, sizeof(why));
    if (rc == KDB_HF_CORRUPT) chk_linef('W', "state file '%s' is not valid and will be ignored (the next hot list replaces it): %s", path, why);
    else if (rc == KDB_HF_UNREADABLE) chk_linef('E', "state file '%s' cannot be read by the user %s: %s", path, chk_me(me, sizeof(me)), why);
    else if (rc == KDB_HF_LOADED) chk_linef('I', "state file '%s': %u zone(s) of the hot list", path, (unsigned)l.n);
    kdb_hotl_free(&l);
}

/* One source.  Returns an exit status: 0 nothing wrong, EXIT_ZONES_FAILED errors were found, EXIT_ERROR / EXIT_RETRY the source could not be read. */
static int run_check(ctx_t *x, const db_source_t *src) {
    char err[DB_ERRLEN];
    ctx_view_reset(x);
    g_chk_zone[0] = '\0';
    g_chk_id = 0;
    bool sqlite = strcmp(x->drv->name, "sqlite3") == 0;
    const char *file = sqlite ? src->database_file : src->conninfo_file;
    if (file && !chk_path_access(sqlite ? "database file" : "conninfo-file", file, sqlite)) return EXIT_ERROR;
    if (g_state_file) chk_state_file(g_state_file);
    db_source_t rsrc = *src;
    rsrc.bad_rows = true;                                 /* (as a load of the view: every zone that is refused is one finding) */
    src = &rsrc;
    int rc = x->drv->open(&x->conn, src, err, sizeof(err));
    if (rc != 0) {
        chk_linef('E', "%s", err);
        return rc == DB_ERR_RETRY ? EXIT_RETRY : EXIT_ERROR;
    }
    int status = EXIT_OK;
    db_schema_info_t si;
    memset(&si, 0, sizeof(si));
    unsigned e0 = g_chk_errors;
    if (x->drv->schema_findings && (rc = x->drv->schema_findings(x->conn, &x->chk_opts, chk_driver_sink, NULL)) != 0) {
        status = db_err(x, rc, "schema");
        goto out;
    }
    if ((rc = x->drv->check_schema(x->conn, &si)) != 0) {
        if (g_chk_errors == e0) status = db_err(x, rc, "schema");          /* schema_findings() said nothing, but the production check refuses */
        else status = EXIT_ZONES_FAILED;
        goto out;
    }
    if (g_chk_errors != e0) {                       /* the schema has errors (a privilege, say): reading would only repeat them */
        status = EXIT_ZONES_FAILED;
        goto out;
    }
    if ((rc = x->drv->begin_snapshot(x->conn)) != 0) {
        status = db_err(x, rc, "snapshot");
        goto out;
    }
    x->has_ext = si.has_ext && x->drv->scan_ext;
    x->snap_open = true;
    rc = x->drv->list_zones(x->conn, zone_cb, x);
    if (rc != 0) {
        status = x->oom ? EXIT_ERROR : db_err(x, rc, "reading the zone list");
        if (x->oom) lg(LOG_ERR, "out of memory");
        goto out_snap;
    }
    if (si.has_domain_views && x->nz > 0 && (rc = x->drv->scan_domain_views(x->conn, NULL, chk_map_cb, x)) != 0) {
        status = x->oom ? EXIT_ERROR : db_err(x, rc, "reading karidns_domain_views");
        if (x->oom) lg(LOG_ERR, "out of memory");
        goto out_snap;
    }
    x->wl = malloc((x->nz ? x->nz : 1) * sizeof(*x->wl));
    if (!x->wl) {
        lg(LOG_ERR, "out of memory");
        status = EXIT_ERROR;
        goto out_snap;
    }
    for (size_t i = 0; i < x->nz; i++) x->wl[x->nwl++] = i;
    if (x->nz > 0) {
        if ((rc = x->drv->zones_with_keys(x->conn, key_cb, x)) != 0) {
            status = x->oom ? EXIT_ERROR : db_err(x, rc, "reading metadata");
            if (x->oom) lg(LOG_ERR, "out of memory");
            goto out_snap;
        }
        qsort(x->keys, x->nk, sizeof(int64_t), cmp_i64);
        if (si.has_profiles && x->drv->scan_profiles && (rc = x->drv->scan_profiles(x->conn, prof_cb, x)) != 0) {
            status = x->prof_oom ? EXIT_ERROR : db_err(x, rc, "reading karidns_profiles");
            if (x->prof_oom) lg(LOG_ERR, "out of memory");
            goto out_snap;
        }
        if ((rc = x->drv->scan_metadata(x->conn, NULL, meta_cb, &x->meta)) != 0) {
            status = x->meta.oom ? EXIT_ERROR : db_err(x, rc, "reading metadata");
            if (x->meta.oom) lg(LOG_ERR, "out of memory");
            goto out_snap;
        }
        if (x->has_ext && (rc = eset_load(x->drv, x->conn, NULL, &x->ext)) != 0) {
            status = x->ext.oom ? EXIT_ERROR : db_err(x, rc, "reading the tags and tinydns attributes");
            if (x->ext.oom) lg(LOG_ERR, "out of memory");
            goto out_snap;
        }
        chk_case_duplicates(x);
        if ((rc = producers_load(x)) != 0) {                 /* 0.8 A10: the catalogs of the producers */
            status = rc;
            goto out_snap;
        }
        int st = run_zones(x, src, true, x->nz);
        producers_free(x);
        if (st == TK_FATAL) {
            if (x->oom) lg(LOG_ERR, "out of memory");
            status = EXIT_ERROR;
            goto out_snap;
        }
        if (st != 0) {
            status = st;
            goto out_snap;
        }
        chk_catalogs(x);
    }
    if (g_chk_errors != e0) status = EXIT_ZONES_FAILED;
out_snap:
    x->snap_open = false;
    x->drv->end_snapshot(x->conn);
out:
    x->drv->close(x->conn);
    x->conn = NULL;
    return status;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* stream mode: -s FD, the long-running loader that karidns starts (beta design 1.2, 1.4, 1.5)                    */
/* ------------------------------------------------------------------------------------------------------------- */

static void on_term(int sig) { (void)sig; g_stop = 1; }

static void cfg_free(lcfg_t *c) {
    for (size_t i = 0; i < c->nviews; i++) {
        free(c->views[i].name);
        free(c->views[i].source);
        free(c->views[i].conninfo);
    }
    free(c->views);
    memset(c, 0, sizeof(*c));
}

static char *dup_kstr(kdb_str_t s) {
    if (!s.p) return NULL;
    char *r = malloc((size_t)s.len + 1);
    if (!r) return NULL;
    memcpy(r, s.p, s.len);
    r[s.len] = '\0';
    return r;
}

static int cfg_from_msg(const kdb_msg_t *m, lcfg_t *c) {
    memset(c, 0, sizeof(*c));
    c->generation = m->u.config.generation;
    snprintf(c->driver, sizeof(c->driver), "%.*s", (int)m->u.config.driver.len, m->u.config.driver.p ? m->u.config.driver.p : "");
    if (m->u.config.server_id.p)
        snprintf(c->server_id, sizeof(c->server_id), "%.*s", (int)m->u.config.server_id.len, m->u.config.server_id.p);
    c->default_ttl = m->u.config.default_ttl;
    c->loader_threads = m->u.config.loader_threads;
    c->dir_only = m->u.config.dir_only;
    c->signer_wait = m->u.config.signer_wait;
    c->bulk_threshold = m->u.config.bulk_threshold;
    c->store_proto = m->u.config.store_proto;
    c->sigw_mark = m->u.config.sigw_mark;
    c->catprod = m->u.config.catprod;
    c->served = m->u.config.served;
    c->not_read = m->u.config.not_read;
    c->views = calloc(m->u.config.n_views ? m->u.config.n_views : 1, sizeof(lview_t));
    if (!c->views) return -1;
    kdb_iter_t it;
    kdb_config_view_t v;
    kdb_config_views(m, &it);
    while (kdb_config_views_next(&it, &v) && c->nviews < m->u.config.n_views) {
        lview_t *d = &c->views[c->nviews++];
        d->index = v.index;
        d->shared = v.shared_source != 0;
        d->name = dup_kstr(v.name);
        d->source = dup_kstr(v.source);
        d->conninfo = dup_kstr(v.conninfo_file);
        d->auto_reload = v.auto_reload;
        d->poll_interval = v.poll_interval;
        d->coalesce_ms = v.coalesce_ms;
        d->max_records = v.max_zone_records;
        d->max_bytes = v.max_zone_bytes;
        d->has_cursor = v.has_cursor;
        d->cursor = v.cursor;
        d->ident_len = v.ident_len;
        memcpy(d->ident, v.ident, v.ident_len);
        if (!d->name || (v.source.p && !d->source) || (v.conninfo_file.p && !d->conninfo)) return -1;
    }
    return 0;
}

static bool streq_n(const char *a, const char *b) { return (a == NULL) == (b == NULL) && (!a || strcmp(a, b) == 0); }

/* Same sources and same conversion parameters: nothing to read again.  (Generation, auto-reload and the poll
 * settings change without a new read.) */
static bool cfg_load_equal(const lcfg_t *a, const lcfg_t *b) {
    if (strcmp(a->driver, b->driver) != 0 || a->default_ttl != b->default_ttl || a->nviews != b->nviews || a->store_proto != b->store_proto) return false;
    for (size_t i = 0; i < a->nviews; i++) {
        const lview_t *x = &a->views[i], *y = &b->views[i];
        if (x->index != y->index || x->shared != y->shared || strcmp(x->name, y->name) != 0 || !streq_n(x->source, y->source) ||
            !streq_n(x->conninfo, y->conninfo) || x->max_records != y->max_records || x->max_bytes != y->max_bytes)
            return false;
    }
    return true;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* D1a step 7 (design 8.4): the hot list and the state file                                                       */
/* ------------------------------------------------------------------------------------------------------------- */

/* One part of a HOT_LIST.  The Backend is not trusted: the entries are bounded (KDB_HOT_MAX, the parts in order, at most 1024 of them) and a view that the
 * current CONFIG does not have is dropped.  The complete list waits in hot_fresh for hot_run(). */
static void hot_part(struct lio *io, const kdb_msg_t *m) {
    const kdb_hot_list_t *h = &m->u.hot_list;
    if (h->part == 0) {
        kdb_hotl_clear(&io->hot_asm);                    /* a list that starts again (or a new one) replaces what was collected */
        io->hot_open = true;
        io->hot_id = h->list_id;
        io->hot_limit = 0;
        io->hot_dropped = 0;
    } else if (!io->hot_open || h->list_id != io->hot_id || h->part != io->hot_next || h->part > 1024) {
        io->hot_open = false;                            /* a part that does not follow: the list is lost, not the stream */
        kdb_hotl_clear(&io->hot_asm);
        lg(LOG_WARNING, "a HOT_LIST part %u does not follow the one before; the list is dropped", (unsigned)h->part);
        return;
    }
    io->hot_next = h->part + 1;
    if (h->part == 0 && h->limit) io->hot_limit = h->limit;       /* (the limit is a property of the list: part 0 says it, a later part does not change it) */
    kdb_iter_t it;
    char view[256], zone[DNS_NAME_TEXT_SIZE];
    bool last_ok = false;
    char last_view[256] = "";
    kdb_hot_entries(m, &it);
    while (kdb_hot_entries_next(&it, view, zone)) {
        bool known = last_ok && strcmp(view, last_view) == 0;
        for (size_t i = 0; !known && i < io->cfg.nviews; i++) known = io->cfg.views[i].name && strcmp(io->cfg.views[i].name, view) == 0;
        if (known) {
            snprintf(last_view, sizeof(last_view), "%s", view);
            last_ok = true;
        }
        if (!known || !kdb_hotl_add(&io->hot_asm, view, zone)) io->hot_dropped++;       /* (a view that is not configured, or beyond KDB_HOT_MAX / out of memory) */
    }
    if (h->last) {
        kdb_hotl_t t = io->hot_fresh;
        io->hot_fresh = io->hot_asm;
        io->hot_asm = t;
        kdb_hotl_clear(&io->hot_asm);
        io->hot_fresh_id = io->hot_id;
        io->hot_fresh_limit = io->hot_limit;
        io->hot_ready = true;
        io->hot_open = false;
    }
}

static int hot_emit(void *ud) { return send_enc((ctx_t *)ud); }

/* the state file at the start: read, and say what it was (the Backend shows it in dbstatus) */
static void hot_file_load(struct lio *io) {
    char why[200] = "";
    io->hot_fstate = KDB_HF_NONE;
    io->hot_why[0] = 0;
    io->hot_on_disk = false;
    if (!g_state_file) return;
    io->hot_fstate = kdb_hotl_file_read(g_state_file, &io->hot_cur, why, sizeof(why));
    switch (io->hot_fstate) {
    case KDB_HF_LOADED:
        io->hot_on_disk = true;
        lg(LOG_INFO, "state file %s: %u zone(s) of the hot list", g_state_file, (unsigned)io->hot_cur.n);
        break;
    case KDB_HF_MISSING:
        lg(LOG_NOTICE, "state file %s does not exist yet; it is written when the Backend sends the hot list", g_state_file);
        break;
    case KDB_HF_CORRUPT:
        lg(LOG_WARNING, "state file %s is ignored: %s; it is replaced by the next hot list", g_state_file, why);
        break;
    default:
        /* a file that is there and cannot be read (permissions, a link, not a regular file) is not replaced: the next hot list would rename over somebody's file */
        snprintf(io->hot_why, sizeof(io->hot_why), "%s", why);
        lg(LOG_ERR, "state file %s cannot be read: %s; it is ignored and NOT replaced (fix it or remove it)", g_state_file, why);
        break;
    }
    io->hot_fzones = io->hot_cur.n;
}

/* After the startup load: the zones of the state file, hottest first, for the Backend to read (WARM_LIST; an empty one when there is none, so that the
 * Backend knows the warm-up has nothing more to wait for).  Only the views the CONFIG has are sent. */
static int warm_send(ctx_t *x, struct lio *io) {
    kdb_hotl_t keep;
    kdb_hotl_init(&keep);
    size_t pos = 0;
    const char *v, *z;
    while (kdb_hotl_next(&io->hot_cur, &pos, &v, &z)) {
        bool known = false;
        for (size_t i = 0; !known && i < io->cfg.nviews; i++) known = io->cfg.views[i].name && strcmp(io->cfg.views[i].name, v) == 0;
        if (known && !kdb_hotl_add(&keep, v, z)) break;
    }
    int rc = kdb_hot_encode(&keep, &x->enc, KDB_T_WARM_LIST, ++io->warm_seq, 0, io->hot_fstate, io->hot_fzones, hot_emit, x);
    if (rc == 0) lg(LOG_INFO, "WARM_LIST: %u zone(s) of the hot list sent to the Backend", (unsigned)keep.n);
    kdb_hotl_free(&keep);
    return rc;
}

/* A complete HOT_LIST: merge it into the list of the state file (what nobody asked for since stays after the new zones), write the file when it differs, tell the
 * Backend.  A failure to write is reported, not fatal: the next list tries again. */
static int hot_run(ctx_t *x, struct lio *io) {
    if (!io->hot_ready) return 0;
    io->hot_ready = false;
    uint8_t status = KDB_HA_NOFILE;
    char err[200] = "";
    if (io->hot_dropped) lg(LOG_NOTICE, "HOT_LIST: %u entries dropped (a view that is not configured, or the list is too long)", (unsigned)io->hot_dropped);
    if (g_state_file && io->hot_fstate == KDB_HF_UNREADABLE) {
        status = KDB_HA_FAILED;
        snprintf(err, sizeof(err), "the state file exists and cannot be read (%s): not replaced", io->hot_why);
    } else if (g_state_file) {
        kdb_hotl_t merged;
        kdb_hotl_init(&merged);
        if (!kdb_hotl_merge(&io->hot_fresh, &io->hot_cur, io->hot_fresh_limit, &merged)) {
            status = KDB_HA_FAILED;
            snprintf(err, sizeof(err), "out of memory");
        } else if (io->hot_on_disk && kdb_hotl_equal(&merged, &io->hot_cur)) {
            status = KDB_HA_UNCHANGED;
        } else {
            kdb_hotl_t t = io->hot_cur;                       /* the merged list is the list now, written or not (a failed write is tried again with the next list) */
            io->hot_cur = merged;
            merged = t;
            if (kdb_hotl_file_write(g_state_file, &io->hot_cur, err, sizeof(err)) == 0) {
                status = KDB_HA_WRITTEN;
                io->hot_on_disk = true;
            } else {
                status = KDB_HA_FAILED;
                io->hot_on_disk = false;
                lg(LOG_ERR, "state file: %s", err);
            }
        }
        kdb_hotl_free(&merged);
    }
    char clean[256];
    clean_reason(err, clean, sizeof(clean));
    if (kdb_enc_begin(&x->enc, KDB_T_HOT_ACK) != 0 || kdb_enc_u64(&x->enc, 1, io->hot_fresh_id) != 0 || kdb_enc_u8(&x->enc, 2, status) != 0 ||
        kdb_enc_u32(&x->enc, 3, g_state_file ? io->hot_cur.n : 0) != 0 || (clean[0] && kdb_enc_str(&x->enc, 4, clean) != 0) ||
        kdb_enc_end(&x->enc) != 0)
        return -1;
    return send_enc(x);
}

static size_t fq_drop_stale(struct lio *io, int64_t now);
static void io_dispatch(struct lio *io, const kdb_frame_t *fr) {
    kdb_msg_t m;
    char why[KDB_REASON_LEN];
    kdb_rc_t rc = kdb_decode(fr, KDB_VIEWS_ANY, &m, why, sizeof(why));
    if (rc != KDB_OK) {
        lg(LOG_ERR, "protocol error from the Backend: %s", why);
        io->failed = true;
        return;
    }
    if (io->is_fetch ? m.type != KDB_T_FETCH_REQ && m.type != KDB_T_CONFIG : m.type == KDB_T_FETCH_REQ) {      /* D1a: the fetch stream carries FETCH_REQ and the CONFIG it is read with, the first stream never a FETCH_REQ */
        lg(LOG_ERR, "protocol error from the Backend: %s on the %s stream", kdb_type_name(m.type), io->is_fetch ? "fetch" : "first");
        io->failed = true;
        return;
    }
    switch (m.type) {
    case KDB_T_FETCH_REQ: {
        const kdb_fetch_req_t *q = &m.u.fetch_req;
        freq_t *f = NULL;
        pthread_mutex_lock(&io->fq_lock);                      /* (only the fetch stream gets a FETCH_REQ, and its lock is initialised) */
        if (q->has_fgp) {                                      /* (0.7 plan A: kept even when the request itself finds no place) */
            io->fq_fgp = q->fg_pressure;
            io->fq_fgp_at = dns_mono_ms();
        }
        if (io->nfq == FQ_MAX) (void)fq_drop_stale(io, dns_mono_ms());      /* (review #279, 2: the requests of the fill the Backend gave up make room first) */
        if (io->nfq < FQ_MAX) f = &io->fq[io->nfq++];
        else if (io->nfbusy < sizeof(io->fbusy) / sizeof(io->fbusy[0])) f = &io->fbusy[io->nfbusy++];
        else io->fq_busy++;                                    /* beyond even that: the Backend's request times out */
        if (f) {
            f->id = q->request_id;
            f->view = q->view;
            f->prio = q->priority;
            f->mode = q->mode;
            f->range = q->has_range;
            f->source_id = q->source_id;
            f->has_serial = q->has_serial;
            f->have_serial = q->have_serial;
            f->at = dns_mono_ms();
            snprintf(f->zone, sizeof(f->zone), "%s", q->name);
            pthread_cond_broadcast(&io->fq_cond);          /* (broadcast: a worker above fq_allowed would take the wake-up) */
        }
        const unsigned queued = (unsigned)io->nfq;
        pthread_mutex_unlock(&io->fq_lock);
        if (atomic_load_explicit(&g_debug, memory_order_relaxed) >= 2) {      /* 0.7 M3: what the Backend asked for, and where it went */
            char shown[210];
            clean_reason(q->name, shown, sizeof(shown));
            lgd(2, "fetch %llu: zone '%s' (view %u, %s): %s (%u queued)", (unsigned long long)q->request_id, shown, (unsigned)q->view,
                q->mode == KDB_FETCH_SUMMARY ? "summary" : q->mode == KDB_FETCH_LOOKUP ? "lookup of a name" : q->mode == KDB_FETCH_LOOKUP_FULL ? "lookup of a name, with the body of the zone" : "whole zone", !f ? "refused, too many are waiting (the Backend's request times out)"
                : f >= io->fq && f < io->fq + FQ_MAX ? "queued" : "answered busy", queued);
        }
        break;
    }
    case KDB_T_HOT_LIST:
        hot_part(io, &m);
        break;
    case KDB_T_DEBUG: {                                        /* 0.7 M2: karictl trace / notrace (checked by kdb_decode(): 0..99) */
        int old = atomic_exchange_explicit(&g_debug, (int)m.u.debug.level, memory_order_relaxed);
        if (old != (int)m.u.debug.level) lgd(1, "debug level %d (was %d)", (int)m.u.debug.level, old);
        break;
    }
    case KDB_T_CONFIG: {
        if (io->is_fetch) {
            fetch_take_cfg(io, fr, &m);
            break;
        }
        lcfg_t nc;
        if (cfg_from_msg(&m, &nc) != 0) {
            cfg_free(&nc);
            lg(LOG_ERR, "out of memory");
            io->failed = true;
            return;
        }
        if (io->have_newcfg && !cfg_load_equal(&io->newcfg, &nc)) io->newcfg_over = true;      /* (two came during one load: the sources went there and maybe back, and the Backend waits for a list of them) */
        cfg_free(&io->newcfg);
        io->newcfg = nc;
        io->have_newcfg = true;
        lg(LOG_INFO, "CONFIG generation %llu: driver %s, %zu view(s)", (unsigned long long)nc.generation, nc.driver,
           nc.nviews);
        break;
    }
    case KDB_T_INVENTORY: {
        kdb_iter_t it;
        kdb_inventory_entry_t e;
        kdb_inventory_entries(&m, &it);
        while (kdb_inventory_entries_next(&it, &e)) {
            io->inv_entries++;
            int slot = io->idx_slot ? io->idx_slot[e.view] : -1;
            if (slot < 0) continue;                  /* a view that is not in the current CONFIG */
            inv_ent_t *ie = inv_get(&io->inv, (uint16_t)slot, e.name);
            if (!ie) {
                lg(LOG_ERR, "out of memory");
                io->failed = true;
                return;
            }
            ie->known = true;
            ie->resident = e.resident;
            ie->dirty = false;
            ie->has_pend = false;
            ie->source_id = e.source_id;
            ie->serial = e.serial;
            memcpy(ie->digest, e.digest, KDB_DIGEST_LEN);
        }
        break;
    }
    case KDB_T_INVENTORY_END:
        io->inv_end = true;
        io->inv_seq = m.u.inventory_end.last_change_seq;
        break;
    case KDB_T_ZONE_RESULT: {
        if (m.u.zone_result.has_source_id) {         /* 0.7 signer-wait: an upsert with KDB_EF_HOLD that the Backend did not hold (it had no image of the zone, refused its version, or has the version): the zone does not wait */
            const int hs = io->idx_slot ? io->idx_slot[m.u.zone_result.view] : -1;
            if (hs >= 0 && (size_t)hs < io->nvn) sigw_del(io, &io->vst[hs], m.u.zone_result.source_id);
            break;
        }
        io->n_results++;
        int zslot = io->idx_slot ? io->idx_slot[m.u.zone_result.view] : -1;
        fev_drain(io, -1);                         /* (the zones the fetch thread served before this result) */
        inv_ent_t *ie = zslot >= 0 ? inv_find(&io->inv, (uint16_t)zslot, m.u.zone_result.name) : NULL;
        if (ie && ie->has_pend && ie->fetched && m.u.zone_result.status != KDB_ST_REJECTED && m.u.zone_result.status != KDB_ST_DELETED) {
            /* a fetch of the zone was served while this load went on: the Backend has that version, or this one, in an order nobody knows (whatever the answer says).
             * When the two are not the same (or a summary was sent for a change, which has no digest to tell), the zone is sent whole by the diff that follows at once. */
            ie->has_pend = false;
            if (m.u.zone_result.status == KDB_ST_SEND_BODY || ie->source_id != ie->p_source_id || ie->serial != ie->p_serial ||
                (ie->p_resident ? memcmp(ie->digest, ie->p_digest, KDB_DIGEST_LEN) != 0 : ie->p_changed)) ie->dirty = true;
            if (ie->dirty) io->again = true;
        } else if (ie) {
            switch (m.u.zone_result.status) {
            case KDB_ST_UNCHANGED:
            case KDB_ST_SEND_BODY:
                if (!ie->has_pend) {                 /* the answer to a deletion: nothing to remember */
                    inv_del(&io->inv, ie);
                    break;
                }
                /* the answer to a summary (the inventory said: no data in memory).  UNCHANGED: the Backend has the version the summary describes
                 * in memory (its serial: records that changed without a new one look the same, so after a change the zone is sent whole).  SEND_BODY: it has another version
                 * in memory; the zone is sent whole by the diff that follows at once. */
                ie->known = true;
                ie->resident = true;
                ie->has_pend = false;
                if (m.u.zone_result.status == KDB_ST_UNCHANGED && !ie->p_changed) {
                    ie->source_id = ie->p_source_id;
                    ie->serial = ie->p_serial;
                    ie->dirty = false;
                } else {
                    ie->dirty = true;
                    io->again = true;
                }
                break;
            case KDB_ST_NOT_RESIDENT:                /* the answer to a body: the Backend has the version in its directory and left the data out (memory-limit).  The
                                                      * inventory says so (a zone it served by a fetch is resident only until it is taken out again, and no message tells
                                                      * of that), and the zone is offered again at once, as a summary: that is what carries the apex */
                if (ie->has_pend) {
                    ie->source_id = ie->p_source_id;
                    ie->serial = ie->p_serial;
                    memcpy(ie->digest, ie->p_digest, KDB_DIGEST_LEN);
                    ie->known = true;
                    ie->has_pend = false;
                }
                ie->resident = false;
                ie->dirty = true;
                io->again = true;
                break;
            case KDB_ST_APPLIED:
            case KDB_ST_SHADOWED:                    /* the Backend has the version that was sent */
                if (ie->has_pend) {
                    ie->source_id = ie->p_source_id;
                    ie->serial = ie->p_serial;
                    memcpy(ie->digest, ie->p_digest, KDB_DIGEST_LEN);
                    ie->known = true;
                    ie->resident = ie->p_resident;     /* (what was sent is in memory, unless it was a summary) */
                    ie->has_pend = false;
                }
                ie->dirty = false;
                break;
            case KDB_ST_REJECTED:                    /* its last version stays; offer the zone again at the next load */
                ie->has_pend = false;
                if (ie->known) {
                    ie->dirty = true;
                } else {
                    ie->refused = true;
                    ie->source_id = ie->p_source_id;
                }
                break;
            default:                                 /* deleted (or unknown to the Backend): nothing to remember */
                inv_del(&io->inv, ie);
                break;
            }
        }
        if (m.u.zone_result.status == KDB_ST_REJECTED) {
            io->n_rejected++;
            fz_add(&io->fz, m.u.zone_result.view, m.u.zone_result.name, m.u.zone_result.reason.p, m.u.zone_result.reason.len);
            if (!io->first_reject[0] && m.u.zone_result.reason.p)
                snprintf(io->first_reject, sizeof(io->first_reject), "%.*s", (int)m.u.zone_result.reason.len,
                         m.u.zone_result.reason.p);
            if (io->n_rejected <= 8)   /* the Backend logs every rejection too; a few here keep the story in one place */
                lg(LOG_WARNING, "the Backend rejected zone '%s' (view %u): %.*s", m.u.zone_result.name,
                   (unsigned)m.u.zone_result.view, (int)m.u.zone_result.reason.len,
                   m.u.zone_result.reason.p ? m.u.zone_result.reason.p : "");
        } else if (m.u.zone_result.status == KDB_ST_SHADOWED) {
            io->n_shadowed++;
            if (io->n_shadowed <= 8)
                lg(LOG_NOTICE, "zone '%s' (view %u) is hidden by a zone in karidns.conf", m.u.zone_result.name,
                   (unsigned)m.u.zone_result.view);
        }
        break;
    }
    case KDB_T_BATCH_RESULT:
        io->batch_results++;
        if (m.u.batch_result.store_error) io->batch_store_err = m.u.batch_result.store_error;     /* (0.7: the store did not record it: do_load() sets the change log back) */
        lg(LOG_INFO, "Backend result for batch %llu: %u applied, %u unchanged, %u rejected, %u deleted%s%s "
                     "(%llu zone result(s), %llu hidden by karidns.conf)",
           (unsigned long long)m.u.batch_result.batch_id, m.u.batch_result.n_applied, m.u.batch_result.n_unchanged,
           m.u.batch_result.n_rejected, m.u.batch_result.n_deleted, io->first_reject[0] ? "; first reason: " : "",
           io->first_reject, (unsigned long long)io->n_results, (unsigned long long)io->n_shadowed);
        break;
    case KDB_T_SERVED:
        if (!sv_answer(io, &m)) {
            lg(LOG_ERR, "out of memory");
            io->failed = true;
        }
        break;
    case KDB_T_RELOAD_REQ:
        /* scope all: a diff of every source against the inventory; one zone: that zone (design 5.2).  The queue holds
         * LREQ_MAX requests (the Backend parks at most 32 clients); a request beyond it becomes a full diff. */
        if (m.u.reload_req.scope == 0 || io->nreq >= LREQ_MAX) {
            io->reload_all = true;
            if (m.u.reload_req.scope == 0) io->all_asked = true;
            io->all_req_id = m.u.reload_req.request_id;
            if (m.u.reload_req.scope == 0 && m.u.reload_req.force) io->all_force = true;
        } else {
            lreq_t *r = &io->req[io->nreq++];
            r->id = m.u.reload_req.request_id;
            const lcfg_t *const c = io->have_newcfg ? &io->newcfg : &io->cfg;
            r->view[0] = '\0';
            for (size_t i = 0; i < c->nviews; i++)
                if (c->views[i].index == m.u.reload_req.view) snprintf(r->view, sizeof(r->view), "%s", c->views[i].name);
            r->force = m.u.reload_req.force != 0;
            r->refused = m.u.reload_req.force == 2;
            snprintf(r->zone, sizeof(r->zone), "%s", m.u.reload_req.zone);
        }
        break;
    default:
        break;
    }
}

/* Read what is there and act on it.  Sets io->eof / io->failed. */
static void io_pump(struct lio *io) {
    for (;;) {
        ssize_t n = read(io->fd, io->rbuf, sizeof(io->rbuf));
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            if (errno == ECONNRESET && !io->is_fetch) {           /* (the Backend closed the first stream with bytes of the loader unread: the end, as a read of 0) */
                io->eof = true;
                return;
            }
            lg(LOG_ERR, "cannot read the stream: %s", strerror(errno));
            io->failed = true;
            return;
        }
        if (n == 0) {
            io->eof = true;
            return;
        }
        if (kdb_framer_feed(&io->fr, io->rbuf, (size_t)n) != KDB_OK) {
            lg(LOG_ERR, "protocol error from the Backend: %s", io->fr.reason);
            io->failed = true;
            return;
        }
        kdb_frame_t fr;
        for (;;) {
            kdb_rc_t rc = kdb_framer_next(&io->fr, &fr);
            if (rc == KDB_MORE) break;
            if (rc != KDB_OK) {
                lg(LOG_ERR, "protocol error from the Backend: %s", io->fr.reason);
                io->failed = true;
                return;
            }
            io_dispatch(io, &fr);
            if (io->failed) return;
        }
    }
}

/* Write the whole buffer to the socket (short writes, EINTR).  While the socket is full, read what the Backend
 * sent: it answers every zone, and a Backend that cannot get rid of its answers must not be waited for. */
static int stream_write(ctx_t *x, const uint8_t *msg, size_t len) {
    struct lio *io = x->io;
    while (len > 0) {
        /* the fetch stream is gone: the load in hand (a manifest pass of millions of zones) ends now, not when it is through, so that the supervisor starts a loader with a new pair of
         * streams (the Backend can read no zone till then) */
        if (!x->fetch && atomic_load_explicit(&g_fetch_died, memory_order_relaxed)) {
            errno = EPIPE;
            return -1;
        }
        if (g_stop || (x->fetch && (atomic_load_explicit(&g_fetch_stop, memory_order_relaxed) || atomic_load_explicit(&io->wstop, memory_order_relaxed)))) {
            errno = EINTR;
            return -1;
        }
        ssize_t n = write(io->fd, msg, len);
        if (n > 0) {
            msg += n;
            len -= (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd p = { io->fd, (short)(x->fetch ? POLLOUT : POLLIN | POLLOUT), 0 };      /* (the fetch stream: its reader thread reads the requests) */
            int r = poll(&p, 1, 1000);
            if (r < 0 && errno != EINTR) return -1;
            if (r > 0 && x->fetch && (p.revents & (POLLHUP | POLLERR))) {
                errno = EPIPE;
                return -1;
            }
            if (r > 0 && !x->fetch && (p.revents & (POLLIN | POLLHUP | POLLERR))) {
                io_pump(io);
                if (io->eof || io->failed) {
                    errno = EPIPE;
                    return -1;
                }
            }
            continue;
        }
        if (n < 0 && !x->fetch && (errno == EPIPE || errno == ECONNRESET)) io->eof = true;      /* (the Backend closed the first stream: the end of the loader, as a read of its end would say) */
        return -1;
    }
    return 0;
}

/* Wait until *flag is set.  0, or -1 when the loader is told to stop or the stream is gone. */
static int io_wait_for(struct lio *io, const bool *flag) {
    while (!*flag) {
        if (g_stop || atomic_load_explicit(&g_fetch_died, memory_order_relaxed)) return -1;
        if (io->eof || io->failed) return -1;
        struct pollfd p = { io->fd, POLLIN, 0 };
        int r = poll(&p, 1, 1000);
        if (r < 0 && errno != EINTR) return -1;
        if (r > 0) io_pump(io);
    }
    return 0;
}

static void drivers_csv(char *out, size_t cap) {
    out[0] = '\0';
    for (size_t i = 0; k_drivers[i]; i++) {
        size_t l = strlen(out);
        snprintf(out + l, cap - l, "%s%s", i ? "," : "", k_drivers[i]->name);
    }
}

/* Wait until every BATCH_END sent has been answered with a BATCH_RESULT: the inventory is only right after the Backend
 * has said what it did with the zones.  0, or -1 when the loader is told to stop or the stream is gone. */
static int io_wait_results(struct lio *io) {
    while (io->batch_results < io->batches_ended) {
        if (g_stop || atomic_load_explicit(&g_fetch_died, memory_order_relaxed)) return -1;
        if (io->eof || io->failed) return -1;
        struct pollfd p = { io->fd, POLLIN, 0 };
        int r = poll(&p, 1, 1000);
        if (r < 0 && errno != EINTR) return -1;
        if (r > 0) io_pump(io);
    }
    return 0;
}

/* view indexes -> slots of the inventory, for the CONFIG now in io->cfg.  false: out of memory */
static bool adopt_views(struct lio *io) {
    if (!io->idx_slot) {
        io->idx_slot = malloc(IDX_SLOTS * sizeof(int32_t));
        if (!io->idx_slot) return false;
    }
    for (size_t i = 0; i < IDX_SLOTS; i++) io->idx_slot[i] = -1;
    for (size_t i = 0; i < io->cfg.nviews; i++) {
        int s = vslot_get(io, io->cfg.views[i].name);
        if (s < 0) return false;
        io->idx_slot[io->cfg.views[i].index] = s;
    }
    return true;
}

static const char *batch_kind_name(uint8_t kind) {
    static const char *const n[] = { "startup", "full", "diff", "zone", "auto" };
    return kind < 5 ? n[kind] : "?";
}

/* ZONE_FAILED for a zone named in a one-zone request whose source could not be read (not_read: the Backend is told that it is no verdict, when it takes that): the request is answered with the
 * reason (the zone itself is not necessarily in the database) */
static int send_request_failure(ctx_t *x, uint16_t view, const char *zone, const char *reason, bool not_read) {
    char why[260];
    clean_reason(reason, why, sizeof(why));
    if (send_simple_header(x) != 0) return -1;
    x->n_failed++;
    if (kdb_enc_begin(&x->enc, KDB_T_ZONE_FAILED) != 0 || kdb_enc_u16(&x->enc, 1, view) != 0 ||
        kdb_enc_name(&x->enc, 2, zone) != 0 || kdb_enc_i64(&x->enc, 3, 0) != 0 || kdb_enc_str(&x->enc, 4, why) != 0 ||
        (not_read && x->io && x->io->cfg.not_read && kdb_enc_u8(&x->enc, 6, 1) != 0) || kdb_enc_end(&x->enc) != 0)
        return -1;
    return send_enc(x);
}

/* where the data of a view is: the file (sqlite3) or the schema (postgresql) in `source` */
static void view_source(const db_driver_t *drv, const lview_t *v, db_source_t *src) {
    bool sqlite = strcmp(drv->name, "sqlite3") == 0;
    src->driver = drv->name;
    src->database_file = sqlite ? v->source : NULL;
    src->conninfo_file = v->conninfo;
    src->schema = sqlite ? NULL : v->source;
    src->busy_timeout_ms = 0;
    src->bad_rows = false;                               /* (store_view(), run_view_once() and run_check() say what their reads are) */
}

/* The wait before a load that repeats a batch the Backend's store could not record: 1 s doubled up to 60 s, and at least four
 * times what the load took (up to 5 min): a source without a change log is listed whole, and the settings of every secondary
 * zone are read, each time, so a full disk must not make that go on without a pause. */
static int64_t store_retry_ms(unsigned tries, int64_t took_ms) {
    int64_t ms = tries < 6 ? (int64_t)1000 << tries : 60000;
    int64_t load = took_ms < 75000 ? took_ms * 4 : 300000;
    return ms > load ? ms : load;
}

/* One batch: the difference between the databases and the Backend's inventory, for every view (only_view >= 0: for that
 * view; only_zone: for that zone, read whatever its serial; req_id: the RELOAD_REQ the batch answers; force: send even
 * a version the Backend has; reconcile: read every zone and let the digest decide).  The batch is sent when something
 * is, or when it answers a request, or when it is the startup batch of a successful load.  0 = done, 1 = some view
 * could not be read (logged; the caller retries), -1 = fatal (stream, memory, stop). */
static int do_load(ctx_t *x, struct lio *io, uint8_t kind, int only_view, const char *only_zone, uint64_t req_id,
                   bool force, bool reconcile) {
    const int64_t load_t0 = dns_mono_ms();
    io->store_quiet = false;
    const lcfg_t *c = &io->cfg;
    const db_driver_t *drv = driver_find(c->driver);
    if (!drv) return -1;
    x->drv = drv;
    x->batch_id = ++io->batch_seq;
    x->batch_kind = kind;
    x->one_view = only_view >= 0;
    x->change_seq = 0;
    x->view_err = false;
    x->batch_open = false;
    x->req_id = req_id;
    x->force = force;
    x->reconcile = reconcile;
    x->sig_set = reconcile && only_view < 0 && !only_zone && x->io;      /* (0.7 signer-wait: this load says which zones wait; not when a view failed, below) */
    x->bulk_threshold = c->bulk_threshold;
    x->nthreads = c->loader_threads >= 1 && c->loader_threads <= 16 ? c->loader_threads : 1;
    x->dir_only = c->dir_only;
    x->store_proto = c->store_proto;
    x->store_full = c->store_proto && force && !only_zone;
    x->map_logged = false;
    x->n_zones = x->n_failed = x->n_unwritten = 0;
    x->n_unchanged = x->n_deleted = x->n_read = 0;
    io->n_results = io->n_rejected = io->n_shadowed = 0;
    io->first_reject[0] = '\0';
    int errs = 0;
    bool seen_view = false;
    /* 0.7 (KDB_FEAT_BATCH_STATUS): where each view's change log stood before this batch; a batch the Backend's store could not record (BATCH_RESULT tag 7) sets them
     * back, so the next load reads those changes again instead of going past them */
    struct vsave { uint64_t seq; bool seq_valid, need_full, noname, forced; uint8_t ident[KDB_IDENT_MAX]; uint8_t ident_len; size_t nwait; int64_t *wait; } *vsave = NULL;      /* (wait: the zones that waited for the signer) */
    size_t nwait = 0;
    for (size_t i = 0; i < io->nvn; i++) nwait += sigw_count(&io->vst[i]);
    if (io->nvn) vsave = calloc(1, io->nvn * sizeof(*vsave) + nwait * sizeof(int64_t));
    const size_t nsave = vsave ? io->nvn : 0;
    int64_t *wait = vsave ? (int64_t *)(void *)(vsave + nsave) : NULL;
    for (size_t i = 0; vsave && i < nsave; i++) {
        vsave[i].wait = wait;
        for (size_t k = 0; k < io->vst[i].nsigw; k++)
            if (io->vst[i].sigw[k].name) wait[vsave[i].nwait++] = io->vst[i].sigw[k].id;
        wait += vsave[i].nwait;
        vsave[i].seq = io->vst[i].seq;
        vsave[i].seq_valid = io->vst[i].seq_valid;
        vsave[i].need_full = io->vst[i].need_full;
        vsave[i].noname = io->vst[i].noname_owed;
        memcpy(vsave[i].ident, io->vst[i].ident, sizeof(vsave[i].ident));      /* (the identity the cursor belongs to: a pass of the batch sets a new one) */
        vsave[i].ident_len = io->vst[i].ident_len;
    }
    io->batch_store_err = 0;
    memset(io->vmask, 0, sizeof(io->vmask));
    io->vmask_len = 0;
    lgd(1, "batch %llu (%s): reading %s%s%s%s%s", (unsigned long long)x->batch_id, batch_kind_name(kind), only_view >= 0 ? "one view" : "every view",
        only_zone ? ", zone " : "", only_zone ? only_zone : "", force ? ", forced" : "", req_id ? ", answers a request" : "");
    for (size_t i = 0; i < c->nviews; i++) {
        const lview_t *v = &c->views[i];
        if (only_view >= 0 && v->index != only_view) continue;
        seen_view = true;
        int slot = vslot_get(io, v->name);
        if (slot < 0) {
            lg(LOG_ERR, "out of memory");
            free(vsave);
            return -1;
        }
        x->vslot = (uint16_t)slot;
        x->view = v->index;
        x->hold_one = only_zone && !force && c->signer_wait && v->auto_reload;      /* (without auto reload nothing would look at a held zone again, sigw_look()) */
        x->hold_all = x->sigw_keep || (!only_zone && kind == KDB_BATCH_DIFF && !force && !x->whole_force && c->signer_wait && v->auto_reload);
        memset(&x->opts, 0, sizeof(x->opts));
        x->opts.default_ttl = c->default_ttl;
        x->opts.max_records = v->max_records;
        x->opts.max_zone_bytes = v->max_bytes;
        x->errtext[0] = '\0';
        x->verdict = x->told = false;
        x->one_zone = only_zone != NULL;
        x->map_view = v->shared ? v->name : NULL;      /* karidns_domain_views decides which zones of the shared source are this view's */
        db_source_t src;
        view_source(drv, v, &src);
        int st;
        if ((size_t)slot < nsave) vsave[slot].forced = x->store_full;
        if (c->store_proto && !only_zone) {            /* 0.7 WP7a: a drain or a pass; a source without karidns_zone_state is listed from the zone list */
            st = store_view(x, &src, v);
            if (st == ST_PLAIN) st = run_view(x, &src, NULL, false);
        } else {
            st = run_view(x, &src, only_zone, false);
        }
        if (x->io_error || x->oom || g_stop) {
            ctx_view_reset(x);
            free(vsave);
            return -1;
        }
        if (st == EXIT_ERROR || st == EXIT_RETRY) {
            if (!only_zone || !(x->verdict || x->told)) {      /* (what the database has of the one zone is the answer to the request, not a load that failed: rw_process() would ask for it again for ever) */
                lg(LOG_ERR, "view '%s' could not be read", v->name);
                errs++;
                io->vmask[v->index >> 3] |= (uint8_t)(1u << (v->index & 7));       /* (a view number is a u16: KDB_VIEW_MASK_MAX octets hold them all) */
                if ((size_t)(v->index >> 3) + 1 > io->vmask_len) io->vmask_len = (size_t)(v->index >> 3) + 1;
            } else {
                fz_add(&io->fz, v->index, only_zone, x->errtext, strlen(x->errtext));
            }
            if (only_zone && send_request_failure(x, v->index, only_zone, x->errtext[0] ? x->errtext : "the database could not be read", !x->verdict) != 0)
                x->io_error = true;
        }
    }
    ctx_view_reset(x);
    x->map_view = NULL;
    if (errs) x->sig_set = false;
    x->view_err = errs > 0;                                    /* 0.8 K6: the batch below says it */
    if (x->io_error) { free(vsave); return -1; }
    if (only_zone && !seen_view && send_request_failure(x, (uint16_t)only_view, only_zone, "the view takes no zones from the database", false) != 0) {
        free(vsave);
        return -1;
    }
    if (!x->batch_open && (req_id || (errs == 0 && (kind == KDB_BATCH_STARTUP || kind == KDB_BATCH_DIFF)))) {
        if (send_simple_header(x) != 0) {          /* an empty batch still tells the Backend the load is complete */
            lg(LOG_ERR, "cannot write the output: %s", strerror(errno));
            free(vsave);
            return -1;
        }
    }
    if (x->batch_open) {
        x->batch_open = false;
        if (send_batch_end(x) != 0) {
            lg(LOG_ERR, "cannot write the output: %s", strerror(errno));
            free(vsave);
            return -1;
        }
        io->batches_ended++;
        char vtxt[300] = "";                       /* an auto batch is made for one view: say which */
        if (kind == KDB_BATCH_AUTO) snprintf(vtxt, sizeof(vtxt), " (view '%.200s')", io->vnames[x->vslot]);
        lg(LOG_INFO, "batch %llu (%s) sent: %u zone(s) read, %u sent, %u failed in the loader, %u deleted, %u unchanged%s%s",
           (unsigned long long)x->batch_id, batch_kind_name(kind), x->n_read, x->n_zones, x->n_failed, x->n_deleted,
           x->n_unchanged, req_id ? " (answers a request)" : "", vtxt);
        if (io_wait_results(io) != 0) { free(vsave); return -1; }
        if (io->batch_store_err) {
            /* (vs_cursor(): what the reads of this batch delivered was not recorded, so the position each kept is dropped too: a long transaction keeps the
             * cursor where it was, and the next read would skip the rows the failed one sent; external review of #424) */
            for (size_t i = 0; vsave && i < nsave; i++) {
                /* what the change log does not say again is lost with the batch: the entries of a forced pass, and a zone that the signer is done with, which has left the list: every zone is listed */
                bool lost = vsave[i].forced;
                for (size_t k = 0; k < vsave[i].nwait && !lost; k++) lost = !sigw_has(&io->vst[i], vsave[i].wait[k]);
                vs_cursor(&io->vst[i], vsave[i].seq, vsave[i].seq_valid);
                io->vst[i].need_full = lost || vsave[i].need_full || (vsave[i].noname && !io->vst[i].noname_owed);      /* (the pass that such names still owed was in this batch) */
                memcpy(io->vst[i].ident, vsave[i].ident, sizeof(vsave[i].ident));
                io->vst[i].ident_len = vsave[i].ident_len;
            }
            for (size_t i = nsave; i < io->nvn; i++) vs_cursor(&io->vst[i], io->vst[i].seq, false);   /* (a view first read by this batch: listed again) */
            io->store_quiet = !dns_said_once_per(&io->store_said_ms, dns_mono_ms(), 600000);
            if (!io->store_quiet) lg(LOG_ERR, "the Backend's store could not record batch %llu (%s): the changes of the batch are read again by the next load", (unsigned long long)x->batch_id,
               strerror((int)io->batch_store_err));
            io->batch_store_err = 0;
            io->store_retry_at = dns_mono_ms() + store_retry_ms(io->store_tries++, dns_mono_ms() - load_t0);
            errs++;
        } else {
            io->store_tries = 0;
            io->store_quiet = false;
            atomic_store_explicit(&io->store_said_ms, 0, memory_order_relaxed);
            io->store_retry_at = 0;
        }
        lgd(2, "batch %llu: the Backend answered %llu zone(s), %llu rejected, %llu hidden by karidns.conf", (unsigned long long)x->batch_id,
            (unsigned long long)io->n_results, (unsigned long long)io->n_rejected, (unsigned long long)io->n_shadowed);
    }
    free(vsave);
    return errs ? 1 : 0;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the fetch thread (D1a, design 6.1): the second stream                                                          */
/* ------------------------------------------------------------------------------------------------------------- */
/* The Backend asks for one zone at a time (FETCH_REQ) on a stream of its own, because a parked query waits for the answer and the first
 * stream is busy with batches (a batch holds the stream from BATCH_BEGIN to BATCH_END, and the Backend answers each zone).  One thread owns the
 * fetch stream: it reads the requests into a queue of FQ_MAX (a request beyond that is answered ZONE_FAILED "busy", so the Backend does not
 * wait for it), takes the most urgent one (priority 0 before 1 before 2, the oldest first) and runs it through the same reader as a one-zone
 * reload (run_view() in fetch mode): its own database connection and snapshot, no batch, no inventory, no results.  The answer is ZONE_BEGIN ..
 * ZONE_IMAGE .. ZONE_END, a summary (mode 1: ZONE_BEGIN and ZONE_END with the summary flag) or ZONE_FAILED with the reason, each with the request
 * id.  The configuration comes on the fetch stream too, before the requests that are read with it (dns_db_stream.h): the first stream's is taken between two loads, and the numbers of the views
 * in the requests would mean other views until then. */
static int g_fetch_fd = -1;
static pthread_mutex_t g_fcfg_lock = PTHREAD_MUTEX_INITIALIZER;
static lcfg_t g_fcfg;
static uint64_t g_fcfg_seq;
#define FW_MAX 16                                   /* workers of the pool: the most loader-threads can be */
typedef struct { struct lio *io; unsigned idx; } fw_arg_t;
static pthread_t g_fetch_tid;
static bool g_fetch_started;

static int cfg_dup(const lcfg_t *s, lcfg_t *d) {
    *d = *s;
    d->views = calloc(s->nviews ? s->nviews : 1, sizeof(lview_t));
    d->nviews = 0;
    if (!d->views) return -1;
    for (size_t i = 0; i < s->nviews; i++) {
        lview_t *v = &d->views[d->nviews++];
        *v = s->views[i];
        v->name = s->views[i].name ? strdup(s->views[i].name) : NULL;
        v->source = s->views[i].source ? strdup(s->views[i].source) : NULL;
        v->conninfo = s->views[i].conninfo ? strdup(s->views[i].conninfo) : NULL;
        if ((s->views[i].name && !v->name) || (s->views[i].source && !v->source) || (s->views[i].conninfo && !v->conninfo)) return -1;
    }
    return 0;
}

/* A CONFIG on the fetch stream: the workers read every request from now on with it.  When its views are not those of the one before, the queued requests are dropped: their view numbers are the old
 * ones, and the Backend makes them again (a worker that has taken one answers it under its old id, which the Backend throws away). */
static void fetch_take_cfg(struct lio *io, const kdb_frame_t *fr, const kdb_msg_t *m) {
    lcfg_t n;
    uint8_t *body = malloc(fr->len);
    if (cfg_from_msg(m, &n) != 0 || !body) {
        cfg_free(&n);
        free(body);
        lg(LOG_ERR, "out of memory (the configuration for the fetch thread)");
        io->failed = true;
        return;
    }
    memcpy(body, fr->body, fr->len);
    const bool same = io->fcfg_body && kdb_config_same_views(io->fcfg_body, io->fcfg_len, body, fr->len);
    free(io->fcfg_body);
    io->fcfg_body = body;
    io->fcfg_len = fr->len;
    pthread_mutex_lock(&io->fq_lock);
    if (!same) io->nfq = io->nfbusy = 0;
    pthread_mutex_lock(&g_fcfg_lock);
    cfg_free(&g_fcfg);
    g_fcfg = n;
    g_fcfg_seq++;
    pthread_mutex_unlock(&g_fcfg_lock);
    pthread_mutex_unlock(&io->fq_lock);
    lgd(1, "fetch stream: CONFIG generation %llu", (unsigned long long)n.generation);
}

/* ZONE_FAILED for a request: the name of the request (canonical: the decoder checked it), source id 0, the reason.  not_read: the database could not be read (it is away, locked, a statement failed), or this
 * loader is not ready: no verdict on the zone.  A Backend that takes tag 6 marks nothing and asks again; for another one every failure but "busy" is a verdict.  What the database has (no such zone, another
 * domain id, data that is no zone) is a verdict: fetch_fail(), send_failed() */
static int fetch_fail_x(ctx_t *x, const freq_t *r, const char *reason, bool not_read) {
    char why[260];
    clean_reason(reason, why, sizeof(why));
    x->n_failed++;
    if (kdb_enc_begin(&x->enc, KDB_T_ZONE_FAILED) != 0 || kdb_enc_u16(&x->enc, 1, r->view) != 0 || kdb_enc_name(&x->enc, 2, r->zone) != 0 ||
        kdb_enc_i64(&x->enc, 3, 0) != 0 || kdb_enc_str(&x->enc, 4, why) != 0 || kdb_enc_u64(&x->enc, 5, r->id) != 0 ||
        (not_read && x->nr_tag && kdb_enc_u8(&x->enc, 6, 1) != 0) || kdb_enc_end(&x->enc) != 0)
        return -1;
    x->nr_sent = not_read;
    fw_lock(x);
    int rc = send_enc(x);
    fw_unlock(x);
    return rc;
}
static int fetch_fail(ctx_t *x, const freq_t *r, const char *reason) { return fetch_fail_x(x, r, reason, false); }
/* the read of the request ended without an answer: x->errtext says why, x->verdict whether that is the database's */
static int fetch_fail_read(ctx_t *x, const freq_t *r) { return fetch_fail_x(x, r, x->errtext[0] ? x->errtext : "the zone could not be read", !x->verdict); }

/* a request that comes before the workers have the first CONFIG (they do not know yet whether the Backend takes tag 6): "busy", which every Backend takes for no verdict */
#define NO_CFG_REASON(lc) ((lc)->driver[0] ? "the loader has no usable configuration yet" : KDB_FETCH_BUSY_REASON)

/* what a fetch worker's ctx_t needs to read for request r on view v with driver drv (fetch_one(), fetch_batch()) */
static void fetch_setup(ctx_t *x, const lcfg_t *lc, const db_driver_t *drv, const lview_t *v, const freq_t *r) {
    const bool is_lookup = r->mode == KDB_FETCH_LOOKUP || r->mode == KDB_FETCH_LOOKUP_FULL;
    x->fetch_req = r->id;
    snprintf(x->fetch_name, sizeof(x->fetch_name), "%s", r->zone);
    x->ref_vname = v->name;
    x->fetch_vname = lc->store_proto ? NULL : v->name;     /* (the store protocol keeps no inventory for the fetch thread to tell) */
    x->fetch_source_id = r->source_id;
    x->fetch_has_serial = r->has_serial;
    x->fetch_have_serial = r->have_serial;
    x->fetch_summary = r->mode == KDB_FETCH_SUMMARY;
    x->fetch_bg = r->prio >= KDB_FETCH_PRIO_BACKGROUND;
    x->fetch_lookup = is_lookup;
    x->lk_full = r->mode == KDB_FETCH_LOOKUP_FULL;
    x->lk_found = false;
    x->drv = drv;
    x->view = r->view;
    x->nthreads = 1;
    x->force = true;                                          /* (no digest gate: the Backend asked for the data) */
    x->bulk_threshold = lc->bulk_threshold;
    x->map_logged = false;
    x->n_zones = x->n_failed = x->n_unwritten = x->n_unchanged = x->n_read = 0;
    x->npsent = 0;                                            /* (unused on this stream: a profile goes out before every zone, send_profile_for()) */
    x->errtext[0] = '\0';
    x->verdict = false;
    memset(&x->opts, 0, sizeof(x->opts));
    x->opts.default_ttl = lc->default_ttl;
    x->opts.max_records = v->max_records;
    x->opts.max_zone_bytes = v->max_bytes;
    x->map_view = v->shared ? v->name : NULL;
}

static void fetch_teardown(ctx_t *x) {
    ctx_view_reset(x);
    x->map_view = NULL;
    x->ref_vname = NULL;
    x->fetch_vname = NULL;
    x->fetch_source_id = 0;
    x->fetch_lookup = false;
    x->lk_full = false;
    x->lk_found = false;
    x->fb = NULL;
}

/* 0.7: several queued requests of one view and one kind (all bodies, or all lookups; fb->rq[0..n)) read together: one snapshot, one find_zones_in() for the zones (the names of the lookups), one statement per
 * table for the bodies, and the keys and profiles once, instead of a dozen statements and a snapshot for every request (the statements were a third of the loader's CPU for a zone).  Every request gets
 * its answer as it would from fetch_one(): the zone (ZONE_BEGIN .. ZONE_END), ZONE_FAILED, or LOOKUP_RESULT (and for KDB_FETCH_LOOKUP_FULL the body of the zone that was found, read as a batch of bodies with the same request ids).
 * 0, or -1 when the stream is gone / the loader is told to stop / out of memory. */
static int fetch_one(ctx_t *x, const lcfg_t *lc, const freq_t *r);
static int fetch_batch(ctx_t *x, const lcfg_t *lc, struct fbatch *fb) {
    const db_driver_t *drv = lc->driver[0] ? driver_find(lc->driver) : NULL;
    x->nr_tag = lc->not_read;
    x->fetch_sigw = lc->store_proto && lc->signer_wait && lc->sigw_mark;      /* (0.7: the bodies of the zones that wait for the signer are marked, run_view(); only for a Backend that takes it) */
    x->catprod_flag = lc->catprod;                            /* (0.8 A10: the Backend takes KDB_ZF_CATALOG_PRODUCED and says the serial it has) */
    const lview_t *v = NULL;
    for (size_t i = 0; i < lc->nviews; i++)
        if (lc->views[i].index == fb->rq[0].view) v = &lc->views[i];
    const char *bad = NULL;
    if (!drv) bad = NO_CFG_REASON(lc);
    else if (!v) bad = "the view is not in the configuration";
    else if (fb->lookup && (!drv->find_zones_in || !lc->store_proto || !drv->manifest_page)) bad = "this loader cannot look up the zone of a name with this driver or without the store protocol";
    else if (!fb->lookup && !drv->find_zone) bad = "this loader cannot read several zones with this driver";
    if (bad) {
        for (size_t i = 0; i < fb->n; i++)
            if (fetch_fail_x(x, &fb->rq[i], bad, !drv || !v) != 0) return -1;
        return 0;
    }
    fetch_setup(x, lc, drv, v, &fb->rq[0]);
    x->fb = fb;
    db_source_t src;
    view_source(drv, v, &src);
    for (size_t i = 0; i < fb->n; i++) fb->done[i] = false;
    int st = run_view(x, &src, NULL, false);
    bool any = false;
    for (size_t i = 0; i < fb->n; i++) any = any || fb->done[i];
    if (fb->lookup && (any || st != EXIT_ERROR || fb->n < 2) && !x->io_error && !x->oom && !g_stop && !atomic_load(&g_fetch_stop)) {      /* (lookups that failed together are made one by one, below) */
        /* the lookups that were answered with a zone and asked for its body (KDB_FETCH_LOOKUP_FULL): a batch of bodies of those zones, with the request ids of the lookups.  The domain id is the one the answer
         * named: a zone that was renamed or made again in between is a failure, as for any request that names the id. */
        size_t nb = 0;
        for (size_t i = 0; i < fb->n; i++) {
            if (!fb->done[i]) {                                   /* (the read of the batch failed before its answer) */
                if (fetch_fail_read(x, &fb->rq[i]) != 0) {
                    fetch_teardown(x);
                    return -1;
                }
                continue;
            }
            if (!fb->lk_found[i] || fb->rq[i].mode != KDB_FETCH_LOOKUP_FULL) continue;
            freq_t *q = &fb->rq[nb];
            *q = fb->rq[i];                                       /* (nb <= i: the entries above nb are not read again) */
            snprintf(q->zone, sizeof(q->zone), "%s", fb->lk_name[i]);
            q->source_id = fb->lk_id[i];
            q->mode = KDB_FETCH_FULL;
            nb++;
        }
        fb->n = nb;
        fb->lookup = false;
        x->fetch_lookup = false;
        x->lk_full = false;
        /* Two lookups that found the same zone are two requests for one body: a batch of bodies has a zone once (fetch_resolve() gives a zone to one request and fails
         * the other), so the requests are read in rounds that have each zone once (a round after the first reads only the zones that were asked for again) */
        while (nb > 0) {
            size_t nu = 0;
            for (size_t i = 0; i < nb; i++) {
                bool again = false;
                for (size_t j = 0; j < nu && !again; j++) again = names_equal(fb->rq[j].zone, fb->rq[i].zone);
                if (again) continue;
                if (i != nu) {                                    /* (the ones asked for again go behind: swapped, the order of a batch does not matter) */
                    const freq_t t = fb->rq[nu];
                    fb->rq[nu] = fb->rq[i];
                    fb->rq[i] = t;
                }
                nu++;
            }
            fb->n = nu;
            for (size_t i = 0; i < nu; i++) fb->done[i] = false;
            snprintf(x->fetch_name, sizeof(x->fetch_name), "%s", fb->rq[0].zone);
            x->errtext[0] = '\0';
            x->verdict = false;
            st = run_view(x, &src, NULL, false);
            if (nu == nb || x->io_error || x->oom || g_stop || atomic_load(&g_fetch_stop)) break;      /* (the requests of the last round are answered below) */
            if (st == EXIT_ERROR && !x->verdict) {                /* (one by one, below: those of this round that have no answer, and the rest) */
                for (size_t i = nu; i < nb; i++) fb->done[i] = false;
                fb->n = nb;
                break;
            }
            for (size_t i = 0; i < nu; i++) {
                if (fb->done[i]) continue;
                if (fetch_fail_read(x, &fb->rq[i]) != 0) {
                    fetch_teardown(x);
                    return -1;
                }
            }
            memmove(&fb->rq[0], &fb->rq[nu], (nb - nu) * sizeof(fb->rq[0]));
            nb -= nu;
            fb->n = nb;
        }
    }
    const bool dead = x->io_error || x->oom || g_stop || atomic_load(&g_fetch_stop);
    int ret = dead ? -1 : 0;
    size_t left = 0;
    for (size_t i = 0; i < fb->n; i++) left += !fb->done[i];
    if (!dead && st == EXIT_ERROR && !x->verdict && left > 0 && fb->n > 1) {
        /* a zone of the batch has a cell that is no value, or a statement failed, and not for a database that is away or locked (EXIT_RETRY): it may be one zone of the batch, and it must not keep the others from
         * being read, now and at every later try.  They are read one by one: a zone with such a cell is refused then (data_note()); when three in a row cannot be read it is the database, and the rest is not tried. */
        char text[sizeof(x->errtext)];
        snprintf(text, sizeof(text), "%s", x->errtext);
        fetch_teardown(x);
        unsigned row = 0;                                         /* the failures in a row */
        for (size_t i = 0; i < fb->n && ret == 0; i++) {
            if (fb->done[i]) continue;
            if (row >= 3) {
                ret = fetch_fail_x(x, &fb->rq[i], text[0] ? text : "the zone could not be read", true);
                continue;
            }
            x->nr_sent = false;
            ret = fetch_one(x, lc, &fb->rq[i]);
            row = x->nr_sent ? row + 1 : 0;
        }
        return ret;
    }
    for (size_t i = 0; i < fb->n && !dead; i++) {
        if (fb->done[i]) continue;                                /* (nothing was sent for it: the Backend is waiting for an answer) */
        if (fetch_fail_read(x, &fb->rq[i]) != 0) ret = -1;
    }
    fetch_teardown(x);
    return ret;
}

/* one request.  0, or -1 when the stream is gone / the loader is told to stop / out of memory */
static int fetch_one(ctx_t *x, const lcfg_t *lc, const freq_t *r) {
    const db_driver_t *drv = lc->driver[0] ? driver_find(lc->driver) : NULL;
    x->nr_tag = lc->not_read;
    x->fetch_sigw = lc->store_proto && lc->signer_wait && lc->sigw_mark;      /* (0.7: the bodies of the zones that wait for the signer are marked, run_view(); only for a Backend that takes it) */
    x->catprod_flag = lc->catprod;                            /* (0.8 A10: the Backend takes KDB_ZF_CATALOG_PRODUCED and says the serial it has) */
    const lview_t *v = NULL;
    for (size_t i = 0; i < lc->nviews; i++)
        if (lc->views[i].index == r->view) v = &lc->views[i];
    if (r->range) return fetch_fail(x, r, "this loader does not read a range of a zone");
    if (!drv) return fetch_fail_x(x, r, NO_CFG_REASON(lc), true);
    if (!v) return fetch_fail_x(x, r, "the view is not in the configuration", true);
    const bool is_lookup = r->mode == KDB_FETCH_LOOKUP || r->mode == KDB_FETCH_LOOKUP_FULL;
    if (is_lookup && (!drv->find_zones_in || !lc->store_proto || !drv->manifest_page)) return fetch_fail(x, r, "this loader cannot look up the zone of a name with this driver or without the store protocol");
    fetch_setup(x, lc, drv, v, r);
    db_source_t src;
    view_source(drv, v, &src);
    (void)run_view(x, &src, r->zone, false);
    freq_t named = *r;                                        /* (what a failure of the request is about: the zone that a lookup found, once there is one) */
    if (x->lk_found && x->lk_full && !x->io_error && !x->oom && !g_stop && !atomic_load(&g_fetch_stop)) {
        /* 0.7, mode KDB_FETCH_LOOKUP_FULL: the answer has gone; the body of the zone it named follows with the same request id, read as for a request of that zone (in the Backend the lookup is a fetch of the zone
         * from the answer on).  The domain id is the one the answer named: a zone that was renamed or made again in between is a failure, as for any request that names the id. */
        snprintf(named.zone, sizeof(named.zone), "%s", x->lk_name);
        snprintf(x->fetch_name, sizeof(x->fetch_name), "%s", x->lk_name);
        x->fetch_lookup = false;
        x->lk_full = false;
        x->fetch_source_id = x->lk_id;
        x->errtext[0] = '\0';
        x->verdict = false;
        (void)run_view(x, &src, named.zone, false);
    }
    fetch_teardown(x);
    if (x->io_error || x->oom || g_stop || atomic_load(&g_fetch_stop)) return -1;
    if (x->n_zones == 0 && x->n_failed == 0)                  /* nothing was sent: the Backend is waiting for an answer */
        return fetch_fail_read(x, &named);
    return 0;
}

/* Ends the workers of the pool (the stream is gone, a worker failed, or the loader stops).  Under fq_lock, so that a worker that is about to wait sees it. */
static void fetch_workers_stop(struct lio *io) {
    pthread_mutex_lock(&io->fq_lock);
    atomic_store(&io->wstop, true);
    pthread_cond_broadcast(&io->fq_cond);
    pthread_mutex_unlock(&io->fq_lock);
}

/* The most urgent of the n queued requests fq[] (arrival order: [0] is the oldest, and if it is not aged none is): priority 0 before 1 before 2, the oldest first; but one that has waited
 * `aging` ms goes first (see FQ_AGING_MS). */
static size_t fq_pick_fg(const freq_t *fq, size_t n, int64_t now, int64_t aging);
/* 0.7 first-fill latency: a request of the fill never goes before one of a query or of the warm-up, however long it waited (with up to 1024 bodies of the fill queued the oldest request was
 * nearly always one of the fill, and the queries waited behind it: the 8-CPU Xeon test server, PostgreSQL 10M zones under 2500 queries a second, 23 % lost).  The aging is kept between the queries and the
 * warm-up; a query never joins a body of the fill on its way (the Backend asks for the zone itself, dns_db_ingest.c), which is what the aging of a background request was for.  Under a flood
 * of queries the fill waits: queries first. */
static size_t fq_pick(const freq_t *fq, size_t n, int64_t now, int64_t aging) {
    const size_t fg = fq_pick_fg(fq, n, now, aging);
    return fg < n ? fg : 0;                                  /* (only the fill is queued: the oldest of it) */
}
/* do more queries wait at the Backend and here than the workers take in one read each?  p, age_ms: as for fq_bg_cap() */
static bool fq_crowded(size_t workers, uint32_t p, int64_t age_ms) { return age_ms >= 0 && age_ms < KDB_FGP_STALE_MS && p > FETCH_BATCH_MAX * (workers ? workers : 1); }
/* the request of the fill whose share is due (FQ_BG_SHARE_MS): the oldest of them; n: none.  end: of the last read of the fill; took: how long it was, or a longer one of the queries since; fg_since: a request of the queries was read after it; crowded: fq_crowded() */
static size_t fq_pick_share(const freq_t *fq, size_t n, int64_t now, int64_t end, int64_t took, bool fg_since, bool crowded) {
    if (!fg_since) return n;
    int64_t rest = took * FQ_BG_SHARE_REST;
    if (crowded || took > FQ_BG_SLOW_MS) rest = took * FQ_BG_SLOW_REST < FQ_BG_SLOW_REST_MAX_MS ? took * FQ_BG_SLOW_REST : FQ_BG_SLOW_REST_MAX_MS;
    if (rest < g_fq_bg_share_ms) rest = g_fq_bg_share_ms;
    if (end && now - end < rest) return n;                  /* (0: the fill was not read yet.  It would be the start of the host, and a loader that starts with it waited a minute) */
    for (size_t i = 0; i < n; i++)
        if (fq[i].prio >= KDB_FETCH_PRIO_BACKGROUND) return now - fq[i].at >= g_fq_bg_share_ms ? i : n;
    return n;
}
/* a read of the fill is over (fq_lock held) */
static void fq_bg_over(struct lio *io, int64_t began) {
    io->fq_bg_active--;
    io->fq_bg_end = dns_mono_ms();
    io->fq_bg_took = io->fq_bg_end - began;
    io->fq_fg_since = false;
    io->fq_fg_took = 0;
}
/* a read of the queries is over (fq_lock held) */
static void fq_fg_over(struct lio *io, int64_t began) {
    const int64_t took = dns_mono_ms() - began;
    if (took > io->fq_fg_took) io->fq_fg_took = took;
}
/* the most urgent among the requests that are not of the fill (priority < KDB_FETCH_PRIO_BACKGROUND): the first of them in arrival order when it has waited `aging` ms, else the lowest
 * priority, the oldest first; n when there is none */
static size_t fq_pick_fg(const freq_t *fq, size_t n, int64_t now, int64_t aging) {
    size_t best = n;
    for (size_t i = 0; i < n; i++) {
        if (fq[i].prio >= KDB_FETCH_PRIO_BACKGROUND) continue;
        if (best == n) {
            best = i;
            if (now - fq[i].at >= aging) break;              /* (the oldest of them has waited long enough: it goes first) */
        } else if (fq[i].prio < fq[best].prio) {
            best = i;
        }
    }
    return best;
}

/* 0.7 first-fill latency: how many workers may read requests of the fill (the background class) at once, and the most requests one such batch takes.  The cost of a read of PostgreSQL is
 * mostly its statements (a batch of DB_IN_MAX zones is one statement per table) but PostgreSQL is CPU-bound and the reads in parallel count too: the 8-CPU Xeon test server, 10M zones, loader-threads 8, the Backend's
 * fill in flight 256: 7 workers on the fill 12.1k zones/s at 20 zones a read, 4 workers 11.2k at 41, 2 workers 8.9k at 127; 7 workers with 896 in flight 13.8k at 112.  So loader-threads - 1
 * workers read the fill (the Backend keeps DB_IN_MAX bodies in flight for each, fill_max_for()), and one only the queries, the warm-up and the lookups: a query never waits behind the fill while
 * loader-threads is 2 or more.  With a single worker (loader-threads 1, a small server) the batch of the
  * fill falls with the foreground pressure P the Backend sends on every FETCH_REQ (tag 9: the requests of queries it holds or has in flight), max(FETCH_BATCH_MAX,
 * DB_IN_MAX * FGP_HALF / (FGP_HALF + P)) (0.7 plan A; before, FETCH_BATCH_MAX for a second after any request of a query or the warm-up): a query waits behind a smaller read the more of
 * them wait (the 8-CPU Xeon test server: without the shrink the queries' p99 under the fill was 45-50 ms instead of 7-9 ms, 20k zones of 150 records).  A value older than KDB_FGP_STALE_MS counts as 0. */
static size_t fq_bg_limit(size_t workers) { return workers <= 1 ? 1 : workers - 1; }
/* the most requests of queries (or the warm-up, lookups) that one batch takes, with nfg of them queued: FETCH_BATCH_MAX, or FETCH_QUEUED_BATCH_MAX while more than that queue */
static size_t fq_fg_cap_n(size_t nfg) { return nfg > FETCH_BATCH_MAX ? FETCH_QUEUED_BATCH_MAX : FETCH_BATCH_MAX; }
static size_t fq_fg_cap(const struct lio *io) {          /* (fq_lock held) */
    size_t nfg = 0;
    for (size_t i = 0; i < io->nfq; i++)
        if (io->fq[i].prio < KDB_FETCH_PRIO_BACKGROUND) nfg++;
    return fq_fg_cap_n(nfg);
}
/* p: the latest tag 9, age_ms: how old it is (< 0: none came) */
static size_t fq_bg_cap(size_t workers, uint32_t p, int64_t age_ms) {
    if (workers > 1) return FETCH_BG_BATCH_MAX;
    if (age_ms < 0 || age_ms >= KDB_FGP_STALE_MS) p = 0;
    if (p > KDB_FGP_MAX) p = KDB_FGP_MAX;                   /* (the decoder refuses more; clamped again where it is used) */
    const size_t cap = (size_t)FETCH_BG_BATCH_MAX * FGP_HALF / (FGP_HALF + p);
    return cap > FETCH_BATCH_MAX ? cap : FETCH_BATCH_MAX;
}
/* (review #279, 2) a request of the fill that waited in the queue as long as the Backend waits for a body (its g_ing_fetch_gone_ms, 20 minutes; not less: one that the Backend waits for and that is dropped here is asked for again only after that time) is not read: the Backend has given it up
 * and asks again for the zone, so it would only take a read of the database and a place of the queue (with a Backend that gave up after 30 s a long flood of queries kept up to FQ_MAX of them, and the requests of queries were
 * then answered busy).  The requests are in arrival order: the first request of the fill is its oldest.  Drops them (fq_lock held) and returns how many. */
#define FQ_BG_STALE_MS (20 * 60 * 1000)
static _Atomic uint64_t g_fq_stale;                        /* requests of the fill dropped for their age, since the start */
static size_t fq_drop_stale(struct lio *io, int64_t now) {
    size_t i = 0;
    while (i < io->nfq && io->fq[i].prio < KDB_FETCH_PRIO_BACKGROUND) i++;
    if (i == io->nfq || now - io->fq[i].at < FQ_BG_STALE_MS) return 0;
    const size_t n0 = io->nfq;
    size_t j = i;
    for (; i < n0; i++) {
        if (io->fq[i].prio >= KDB_FETCH_PRIO_BACKGROUND && now - io->fq[i].at >= FQ_BG_STALE_MS) continue;
        if (j != i) io->fq[j] = io->fq[i];
        j++;
    }
    io->nfq = j;
    atomic_fetch_add_explicit(&g_fq_stale, n0 - j, memory_order_relaxed);
    return n0 - j;
}
/* may a worker take a request now: one of a query (or the warm-up, a lookup), or one of the fill while fewer than fq_bg_limit() workers read the fill (fq_lock held) */
static bool fq_takeable(const struct lio *io) {
    if (io->nfq == 0) return false;
    if (io->fq_bg_active < fq_bg_limit(io->fq_allowed)) return true;
    for (size_t i = 0; i < io->nfq; i++)
        if (io->fq[i].prio < KDB_FETCH_PRIO_BACKGROUND) return true;
    return false;
}

/* 0.7: the worker has taken request *r as the most urgent; more requests of the same kind join it (fq_lock held; `queued` = what was queued before r was taken).  Same view, same priority (a query that
 * waits is never held up by a batch of the background fill), same kind: bodies of zones (KDB_FETCH_FULL), or lookups of names (the candidate names of all together fit one find_zones_in()); a zone that is
 * already in the batch is left for the next one.  The batch is at most maxn (fq_bg_cap(): FETCH_BATCH_MAX, or FETCH_BG_BATCH_MAX for the fill), and no more than this worker's share of what is
 * queued, so that the other workers of the pool still have requests.
 * fb->n < 2 afterwards: nothing joined, r is read as a single request. */
static void fetch_take(struct lio *io, struct fbatch *fb, const freq_t *r, size_t queued, size_t maxn) {
    fb->n = 0;
    if (r->range || (r->mode != KDB_FETCH_FULL && r->mode != KDB_FETCH_LOOKUP && r->mode != KDB_FETCH_LOOKUP_FULL)) return;
    const size_t workers = io->fq_allowed ? io->fq_allowed : 1;
    size_t cap = (queued + workers - 1) / workers;
    if (maxn > FETCH_BATCH_MAX && cap < maxn) cap = maxn;    /* (0.7: a large batch of the fill takes what is queued, up to maxn: one statement of DB_IN_MAX zones is the point; the queries keep a worker, fq_bg_cap()) */
    if (cap > maxn) cap = maxn;
    if (cap > FB_MAX) cap = FB_MAX;
    if (cap < 2) return;
    const char *tmp[DB_LOOKUP_MAX];
    fb->lookup = r->mode != KDB_FETCH_FULL;
    fb->rq[0] = *r;
    fb->n = 1;
    size_t names = fb->lookup ? lookup_names(r->zone, tmp, DB_LOOKUP_MAX) : 0;
    for (size_t i = 0; i < io->nfq && fb->n < cap;) {
        const freq_t *q = &io->fq[i];
        bool join = q->view == r->view && q->prio == r->prio && !q->range && (fb->lookup ? q->mode == KDB_FETCH_LOOKUP || q->mode == KDB_FETCH_LOOKUP_FULL : q->mode == KDB_FETCH_FULL);
        if (join && fb->lookup) {
            size_t k = lookup_names(q->zone, tmp, DB_LOOKUP_MAX);
            if (names + k > DB_LOOKUP_MAX) join = false;
            else names += k;
        } else if (join) {
            for (size_t j = 0; j < fb->n && join; j++) join = !names_equal(fb->rq[j].zone, q->zone);
        }
        if (!join) {
            i++;
            continue;
        }
        fb->rq[fb->n++] = *q;
        memmove(&io->fq[i], &io->fq[i + 1], (io->nfq - i - 1) * sizeof(io->fq[0]));
        io->nfq--;
    }
}

/* a worker of the pool: takes the most urgent request (priority 0 before 1 before 2, the oldest first; but one that has waited FQ_AGING_MS goes first, the
 * oldest of them, so that no priority starves another) and runs it through the same reader as a one-zone
 * reload, on a database connection of its own.  Worker n works only while loader-threads is more than n (a smaller loader-threads after a reconfiguration
 * lets the workers above it rest; they are not ended). */
static void *fetch_worker(void *arg) {
    fw_arg_t *a = arg;
    struct lio *io = a->io;
    dns_thread_namef("kd-ldfetch", a->idx);
    t_fetch_worker = true;
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.io = io;
    x.fetch = true;
    kdb_enc_init(&x.enc);
    lcfg_t lc;
    memset(&lc, 0, sizeof(lc));
    uint64_t seen = 0;
    struct fbatch *fb = calloc(1, sizeof(*fb));            /* (NULL: no batches, every request is read alone) */
    for (;;) {
        pthread_mutex_lock(&io->fq_lock);
        while (!atomic_load(&io->wstop) && !(a->idx < io->fq_allowed && (fq_drop_stale(io, dns_mono_ms()), fq_takeable(io)))) {      /* (review #279, 2: a request of the fill the Backend gave up is not read) */
            io->fq_idle++;
            if (atomic_load(&g_ref_rest) == 0) {
                pthread_cond_wait(&io->fq_cond, &io->fq_lock);
                io->fq_idle--;
                continue;
            }
            struct timespec ts;                                   /* (a count of refused zones is still to be said) */
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += 1;
            (void)pthread_cond_timedwait(&io->fq_cond, &io->fq_lock, &ts);
            io->fq_idle--;
            pthread_mutex_unlock(&io->fq_lock);
            lg_refused_rest();
            pthread_mutex_lock(&io->fq_lock);
        }
        if (atomic_load(&io->wstop)) {
            pthread_mutex_unlock(&io->fq_lock);
            break;
        }
        const int64_t tnow = dns_mono_ms();
        const bool fill_ok = io->fq_bg_active < fq_bg_limit(io->fq_allowed);
        const int64_t fgp_age = io->fq_fgp_at ? tnow - io->fq_fgp_at : -1;
        size_t best = fill_ok ? fq_pick(io->fq, io->nfq, tnow, g_fq_aging_ms) : fq_pick_fg(io->fq, io->nfq, tnow, g_fq_aging_ms);
        const size_t due = io->fq_bg_active == 0 && io->fq[best].prio < KDB_FETCH_PRIO_BACKGROUND ? fq_pick_share(io->fq, io->nfq, tnow, io->fq_bg_end, io->fq_bg_took > io->fq_fg_took ? io->fq_bg_took : io->fq_fg_took, io->fq_fg_since, fq_crowded(io->fq_allowed, io->fq_fgp, fgp_age)) : io->nfq;
        const bool share = due < io->nfq;
        if (share) best = due;
        freq_t r = io->fq[best];                                  /* (fq_takeable(): there is one) */
        const size_t queued = io->nfq;
        memmove(&io->fq[best], &io->fq[best + 1], (io->nfq - best - 1) * sizeof(io->fq[0]));
        io->nfq--;
        const bool bg = r.prio >= KDB_FETCH_PRIO_BACKGROUND;      /* (this worker reads the fill: one place of fq_bg_active until the read is over) */
        if (bg) io->fq_bg_active++;
        else io->fq_fg_since = true;
        if (fb) fetch_take(io, fb, &r, queued, share ? FETCH_BATCH_MAX : bg ? fq_bg_cap(io->fq_allowed, io->fq_fgp, fgp_age) : fq_fg_cap(io));
        pthread_mutex_lock(&g_fcfg_lock);                         /* (before fq_lock is given back: the request is read with the CONFIG that stands before it in the stream, fetch_take_cfg()) */
        if (g_fcfg_seq != seen) {
            cfg_free(&lc);
            if (cfg_dup(&g_fcfg, &lc) != 0) cfg_free(&lc);       /* (out of memory: the request below says there is no configuration) */
            seen = g_fcfg_seq;
        }
        pthread_mutex_unlock(&g_fcfg_lock);
        pthread_mutex_unlock(&io->fq_lock);
#ifdef KARIDNS_TEST_EVICT
        test_fetch_pause();
        if (g_test_fetch_delay_ms > 0) {                          /* (a test build: a slow database, a read costs this much whatever its size, as a statement of PostgreSQL does) */
            struct timespec ts = { g_test_fetch_delay_ms / 1000, (long)(g_test_fetch_delay_ms % 1000) * 1000000L };
            nanosleep(&ts, NULL);
        }
        if (bg && g_test_fill_fail) {                         /* (a test build: the fill's reads fail, see g_test_fill_fail) */
            int frc = 0;
            x.nr_tag = lc.not_read;
            if (fb && fb->n >= 2) for (size_t i = 0; i < fb->n && frc == 0; i++) frc = fetch_fail_x(&x, &fb->rq[i], "test: an injected read error of the database", true);
            else frc = fetch_fail_x(&x, &r, "test: an injected read error of the database", true);
            pthread_mutex_lock(&io->fq_lock);
            fq_bg_over(io, tnow);
            pthread_cond_broadcast(&io->fq_cond);
            pthread_mutex_unlock(&io->fq_lock);
            if (frc != 0) {
                atomic_store(&g_fetch_died, true);
                fetch_workers_stop(io);
                break;
            }
            continue;
        }
#endif
        x.fetch_change_seq = atomic_load(&g_change_seq);      /* (before the snapshot: a change that is counted here is in it) */
        const int frc = fb && fb->n >= 2 ? fetch_batch(&x, &lc, fb) : fetch_one(&x, &lc, &r);
        pthread_mutex_lock(&io->fq_lock);
        if (bg) {
            fq_bg_over(io, tnow);
            pthread_cond_broadcast(&io->fq_cond);                 /* (a worker that waited because the fill had its workers may take it now) */
        } else {
            fq_fg_over(io, tnow);
        }
        pthread_mutex_unlock(&io->fq_lock);
        if (frc != 0) {
            atomic_store(&g_fetch_died, true);                    /* (the stream or the memory is gone: this process does not serve the fetch stream again) */
            fetch_workers_stop(io);
            break;
        }
    }
    free(fb);
    cfg_free(&lc);
    ctx_view_reset(&x);
    keep_drop(&x);
    kdb_enc_free(&x.enc);
    return NULL;
}

/* 0.7: the reads of the fetch pool in one line (LOG_INFO): every FR_REPORT_MS while they go on, and once FR_IDLE_MS after they stopped (the end of a fill), so that the zones of a read
 * (zones / reads) can be seen without a debug level: "fetch reads in 60 s: queries 120 reads 130 zones, fill 400 reads 51200 zones (128.0 zones a read)"; a read is one IN statement per table for a group of zones, or the reads of one zone. */
#define FR_REPORT_MS 60000
#define FR_IDLE_MS 2000
typedef struct {
    uint64_t calls[2], zones[2];     /* the counters at the last line */
    uint64_t seen;                   /* the sum of the calls at the last look (a change means reads went on) */
    int64_t since, last_change;      /* when the last line was written; when the last change was seen */
    uint64_t stale;                  /* (review #279, 2) g_fq_stale at the last line of it */
} fr_state_t;
static void fr_report(fr_state_t *s, int64_t now) {
    const uint64_t st = atomic_load_explicit(&g_fq_stale, memory_order_relaxed);
    if (st != s->stale) {
        lg(LOG_INFO, "dropped %llu requests of the fill that waited %d s in the queue (the Backend gave them up and asks for the zones again)", (unsigned long long)(st - s->stale), FQ_BG_STALE_MS / 1000);
        s->stale = st;
    }
    uint64_t c[2], z[2];
    for (int i = 0; i < 2; i++) {
        c[i] = atomic_load_explicit(&g_fr_calls[i], memory_order_relaxed);
        z[i] = atomic_load_explicit(&g_fr_zones[i], memory_order_relaxed);
    }
    if (c[0] + c[1] != s->seen) {
        s->seen = c[0] + c[1];
        s->last_change = now;
    }
    const uint64_t dc0 = c[0] - s->calls[0], dc1 = c[1] - s->calls[1];
    if (dc0 + dc1 == 0) {
        s->since = now;
        return;
    }
    if (now - s->since < FR_REPORT_MS && now - s->last_change < FR_IDLE_MS) return;
    const uint64_t dz0 = z[0] - s->zones[0], dz1 = z[1] - s->zones[1];
    lg(LOG_INFO, "fetch reads in %lld s: queries %llu reads %llu zones, fill %llu reads %llu zones (%.1f zones a read)", (long long)((now - s->since + 500) / 1000),
       (unsigned long long)dc0, (unsigned long long)dz0, (unsigned long long)dc1, (unsigned long long)dz1, dc1 ? (double)dz1 / (double)dc1 : 0.0);
    for (int i = 0; i < 2; i++) {
        s->calls[i] = c[i];
        s->zones[i] = z[i];
    }
    s->since = now;
}

/* the thread that owns the fetch stream: reads the requests into the queue (a request beyond FQ_MAX is answered "busy"), keeps the pool at loader-threads
 * workers (started when a request finds none idle) and ends them when the stream is gone */
static void *fetch_main(void *arg) {
    dns_thread_name("kd-ldio");
    int fd = (int)(intptr_t)arg;
    struct lio *io = calloc(1, sizeof(*io));
    uint8_t *body = malloc(KDB_MAX_BODY);
    if (!io || !body) {
        lg(LOG_ERR, "out of memory (the fetch thread)");
        atomic_store(&g_fetch_died, true);
        free(io);
        free(body);
        return NULL;
    }
    io->fd = fd;
    io->body = body;
    io->is_fetch = true;
    pthread_mutex_init(&io->fq_lock, NULL);
    pthread_mutex_init(&io->wlock, NULL);
    pthread_cond_init(&io->fq_cond, NULL);
    io->fq_allowed = 1;
    kdb_framer_init(&io->fr, KDB_FROM_BACKEND, body, KDB_MAX_BODY);
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.io = io;
    x.fetch = true;
    kdb_enc_init(&x.enc);
    fw_arg_t warg[FW_MAX];
    pthread_t wtid[FW_MAX];
    unsigned nw = 0;
    fr_state_t fr;
    memset(&fr, 0, sizeof(fr));
    fr.since = dns_mono_ms();
    while (!g_stop && !atomic_load(&g_fetch_stop) && !atomic_load(&io->wstop) && !io->eof && !io->failed) {
        while (io->nfbusy > 0) {                              /* the requests that did not fit the queue (only this thread uses them) */
            freq_t *b = &io->fbusy[--io->nfbusy];
            if (fetch_fail(&x, b, KDB_FETCH_BUSY_REASON) != 0) goto out;
        }
        struct pollfd p = { fd, POLLIN, 0 };
        int pr = poll(&p, 1, 200);
        if (pr < 0 && errno != EINTR) break;
        if (pr > 0) io_pump(io);
        fr_report(&fr, dns_mono_ms());
        pthread_mutex_lock(&g_fcfg_lock);
        unsigned want = g_fcfg.loader_threads >= 1 && g_fcfg.loader_threads <= FW_MAX ? g_fcfg.loader_threads : 1;
        pthread_mutex_unlock(&g_fcfg_lock);
        for (;;) {
            pthread_mutex_lock(&io->fq_lock);
            if (io->fq_allowed != want) {
                io->fq_allowed = want;
                pthread_cond_broadcast(&io->fq_cond);
            }
            bool need = io->nfq > io->fq_idle && nw < want;
            pthread_mutex_unlock(&io->fq_lock);
            if (!need) break;
            warg[nw].io = io;
            warg[nw].idx = nw;
            if (pthread_create(&wtid[nw], NULL, fetch_worker, &warg[nw]) != 0) {
                lg(LOG_ERR, "cannot start a fetch worker");
                if (nw == 0) goto out;                        /* (none at all: nobody would serve the stream) */
                break;
            }
            nw++;
        }
    }
out:
    if (io->failed) lg(LOG_ERR, "the fetch stream is closed (protocol error)");
    else if (io->eof) lg(LOG_NOTICE, "the Backend closed the fetch stream");
    if (!g_stop && !atomic_load(&g_fetch_stop)) atomic_store(&g_fetch_died, true);     /* (not asked to end: this process does not serve the fetch stream again) */
    fetch_workers_stop(io);
    for (unsigned i = 0; i < nw; i++) pthread_join(wtid[i], NULL);
    kdb_enc_free(&x.enc);
    close(fd);                                              /* (the Backend sees the end of the stream) */
    pthread_cond_destroy(&io->fq_cond);
    pthread_mutex_destroy(&io->fq_lock);
    pthread_mutex_destroy(&io->wlock);
    free(body);
    free(io->fcfg_body);
    free(io);
    return NULL;
}

/* start the thread (once, when the first CONFIG is in use); a stream that is not a stream socket is refused */
static void fetch_thread_start(void) {
    if (g_fetch_fd < 0 || g_fetch_started) return;
    sigset_t all, old;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, &old);                   /* signals are for the main thread */
    int rc = pthread_create(&g_fetch_tid, NULL, fetch_main, (void *)(intptr_t)g_fetch_fd);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    if (rc != 0) {
        lg(LOG_ERR, "cannot start the fetch thread: %s", strerror(rc));
        return;
    }
    g_fetch_started = true;
    lg(LOG_INFO, "fetch stream on descriptor %d: the fetch thread is running", g_fetch_fd);
}

static void fetch_thread_stop(void) {
    if (!g_fetch_started) return;
    atomic_store(&g_fetch_stop, true);
    pthread_join(g_fetch_tid, NULL);
    g_fetch_started = false;
    pthread_mutex_lock(&g_fcfg_lock);
    cfg_free(&g_fcfg);
    pthread_mutex_unlock(&g_fcfg_lock);
}


/* ------------------------------------------------------------------------------------------------------------- */
/* auto reload (B9, design 6): `auto-reload yes;`                                                                 */
/* ------------------------------------------------------------------------------------------------------------- */
/* Every poll-interval a view with auto reload asks its persistent connection for PRAGMA data_version.  When it changed,
 * the end of the change log decides whether a zone was touched (no new rows: nothing to do); the first change starts a
 * coalesce window, and when it ends one batch of kind auto is made by do_load() for that view: the same diff as a
 * `karictl reload` (change log since the last load, serials, digest gate, ZONE_DELETE for zones that left the database;
 * a gap in the log or a reset one compares every zone).  Without karidns_changes the batch compares serials only.
 * Everything runs in the main loop of the stream (no thread): a batch in progress is finished before the next poll, and
 * requests of the Backend wait in the queue until the loop comes round again.
 *
 * B10, PostgreSQL: poll_version() drains the LISTEN notifications of the persistent connection (and pings the server now and
 * then, so a dead connection fails the poll and is reopened with a catch-up check); the connection's socket (wait_fd()) is in
 * the poll set of the main loop, so a notification makes the view due at once instead of at the next poll-interval.  The
 * position in the change log is the driver's cursor (dns_db_driver.h changes_unsettled): changes_since() is called by every
 * batch, not only when the cursor grew, and the data_version style pre-check of auto_changed() is not used. */

static void auto_set_err(struct lio *io, uint16_t slot, bool load, const char *what, const char *msg) {
    vstate_t *vs = &io->vst[slot];
    char *dst = load ? vs->lerr : vs->perr;
    char shown[100], text[AUTO_ERRLEN];
    clean_reason(msg, shown, sizeof(shown));
    snprintf(text, sizeof(text), "%s: %s", what, shown);
    if (strcmp(dst, text) != 0) {                          /* log a condition once, not at every poll */
        snprintf(dst, AUTO_ERRLEN, "%s", text);
        lg(LOG_WARNING, "view '%s': auto reload: %s", io->vnames[slot], text);
    }
}

static uint64_t auto_poll_ms(const lview_t *v) { return (uint64_t)(v->poll_interval ? v->poll_interval : 1) * 1000u; }

static void auto_close(vstate_t *vs) {
    if (vs->pconn) vs->pdrv->close(vs->pconn);
    vs->pconn = NULL;
    vs->dv_valid = false;
}

/* auto reload is (now) off for this view: forget everything about it but need_full: the zones that a lost batch had are compared by the next load, whoever asks for it */
static void auto_off(vstate_t *vs) {
    auto_close(vs);
    vs->opened_once = false;
    vs->next_poll = vs->flush_at = vs->open_retry_at = 0;
    vs->pending = 0;
    vs->last_poll = 0;
    vs->perr[0] = vs->lerr[0] = '\0';
}

/* a change was seen: the first one starts the coalesce window, which later ones do not extend */
static void auto_mark(vstate_t *vs, int64_t now, uint32_t coalesce_ms, uint32_t n) {
    if (!vs->flush_at) vs->flush_at = now + (int64_t)coalesce_ms;
    if (n > vs->pending) vs->pending = n;
}

/* open the persistent connection and take the baseline.  startup_pending: a load follows (the baseline is taken before it,
 * so that a commit during the load is seen by the next poll); otherwise changes may have been missed (auto reload was off,
 * the connection was lost): check, which costs one diff. */
static bool auto_open(struct lio *io, const lview_t *v, uint16_t slot, bool startup_pending) {
    vstate_t *vs = &io->vst[slot];
    const db_driver_t *drv = driver_find(io->cfg.driver);
    int64_t now = dns_mono_ms();
    vs->open_retry_at = now + (int64_t)auto_poll_ms(v);
    if (!drv || !drv->poll_version) {
        auto_set_err(io, slot, false, "cannot watch the database", "the driver has no change detector");
        return false;
    }
    db_source_t src;
    view_source(drv, v, &src);
    char err[DB_ERRLEN];
    db_conn_t *c = NULL;
    int rc = drv->open(&c, &src, err, sizeof(err));
    if (rc != 0) {
        auto_set_err(io, slot, false, "cannot open the database", err);
        return false;
    }
    db_schema_info_t si;
    memset(&si, 0, sizeof(si));
    uint64_t dv = 0;
    bool repl = false;
    if ((rc = drv->check_schema(c, &si)) != 0 || (rc = drv->poll_version(c, &dv, &repl)) != 0) {
        auto_set_err(io, slot, false, "cannot watch the database", drv->errmsg(c));
        drv->close(c);
        return false;
    }
    vs->pconn = c;
    vs->pdrv = drv;
    vs->has_changes = si.has_changes;
    vs->dv = dv;
    vs->dv_valid = true;
    vs->next_poll = now + (int64_t)auto_poll_ms(v);
    vs->perr[0] = '\0';
    if (strcmp(drv->name, "postgresql") == 0 && drv->wait_fd && drv->wait_fd(c) < 0)         /* the driver then reads the change log by timer */
        lg(LOG_NOTICE, "view '%s': auto reload: the server refuses LISTEN (a standby?); the change log is read every %llu s instead",
           io->vnames[slot], (unsigned long long)(auto_poll_ms(v) / 1000));
    if (!si.has_changes && !vs->nolog_auto_warned) {
        vs->nolog_auto_warned = true;
        if (strcmp(drv->name, "sqlite3") == 0)
            lg(LOG_WARNING, "view '%s': auto-reload is on but the database has no karidns_changes table; changes are noticed "
                            "(PRAGMA data_version) and zones are compared by serial only, so an edit that keeps the serial is not "
                            "picked up (apply db/karidns_ext.sqlite3.sql, or 'karictl reload <zone>'; with the zone store 'karictl reload <zone> force')",
               io->vnames[slot]);
        else
            lg(LOG_WARNING, "view '%s': auto-reload is on but the database has no usable karidns_changes table (schema version 2); "
                            "nothing is notified without the triggers of db/karidns_ext.pgsql.sql, and zones are compared by serial "
                            "only (apply db/karidns_ext.pgsql.sql, or db/karidns_ext_v1_to_v2.pgsql.sql, or use 'karictl reload <zone>'; with the zone "
                            "store 'karictl reload <zone> force')",
               io->vnames[slot]);
    }
    if (!startup_pending) {                                 /* auto reload was just switched on, or the connection was lost: what */
        lg(LOG_INFO, "view '%s': auto reload %s; checking for changes", io->vnames[slot],   /* happened meanwhile is not known */
           vs->opened_once ? "reopened the database" : "is on");
        auto_mark(vs, now, v->coalesce_ms, 1);
    }
    vs->opened_once = true;
    return true;
}

/* top of the loop, before a load: views that have auto reload on get their connection (and baseline) first; views that
 * have it off, or left the configuration, lose theirs.  A change of karidns.conf takes effect here. */
static void auto_prepare(struct lio *io, bool load_follows) {
    int64_t now = dns_mono_ms();
    for (size_t s = 0; s < io->nvn; s++) {
        const lview_t *v = NULL;
        for (size_t i = 0; i < io->cfg.nviews; i++)
            if (strcasecmp(io->cfg.views[i].name, io->vnames[s]) == 0) v = &io->cfg.views[i];
        if (!v || !v->auto_reload) {
            if (io->vst[s].pconn || io->vst[s].opened_once || io->vst[s].flush_at) {
                lg(LOG_NOTICE, "view '%s': auto reload is off", io->vnames[s]);
                auto_off(&io->vst[s]);
            }
            continue;
        }
        if (!io->vst[s].pconn && now >= io->vst[s].open_retry_at) auto_open(io, v, (uint16_t)s, load_follows);
    }
}

/* the end of the change log decides whether the data_version change touched a zone */
static void auto_changed(vstate_t *vs, const lview_t *v, int64_t now) {
    uint32_t n = 1;
    if (vs->has_changes && vs->pdrv->changes_max && !vs->pdrv->changes_unsettled) {
        uint64_t mx = 0;
        if (vs->pdrv->changes_max(vs->pconn, &mx) == 0) {
            if (vs->seq_valid && mx == vs->seq) return;               /* nothing was logged since the last load */
            if (vs->seq_valid && mx > vs->seq) n = mx - vs->seq > UINT32_MAX ? UINT32_MAX : (uint32_t)(mx - vs->seq);
        }                                                              /* else: the log was reset or cannot be read: the load decides */
    }
    auto_mark(vs, now, v->coalesce_ms, n);
}

/* 0.8: the zones that wait for the signer are looked at again, each poll-interval, on the connection of the poll: one that the signer's state says is signed is read, as by a reload of that zone (which looks
 * at the state again in the snapshot it reads in).  The signer asks for that reload itself; this is for the one that came before the state was written (a signer of 0.7, PostgreSQL), was refused
 * or was lost.  A list longer than SIGW_LOOK is looked at in turns.  Nothing is asked while no zone waits.  0, or -1 (fatal, as auto_view()) */
#define SIGW_LOOK 1000
static int sigw_look(ctx_t *x, struct lio *io, const lview_t *v, uint16_t slot, bool *dirty) {
    vstate_t *vs = &io->vst[slot];
    sigw_clean(vs);
    if (!vs->nsigw || !vs->pconn || !io->cfg.signer_wait || !vs->pdrv->signer_state_in) return 0;
    if (vs->sigw_at >= vs->nsigw) vs->sigw_at = 0;
    const size_t n = vs->nsigw - vs->sigw_at < SIGW_LOOK ? vs->nsigw - vs->sigw_at : SIGW_LOOK;
    int64_t *ids = malloc(n * sizeof(*ids));
    bool *f = malloc(3 * n * sizeof(*f));
    char (*name)[DNS_NAME_TEXT_SIZE] = malloc(RW_ZONES * sizeof(*name));
    size_t nr = 0, seen = 0;
    int ret = 0;
    if (ids && f && name) {
        for (size_t i = 0; i < n; i++) ids[i] = vs->sigw[vs->sigw_at + i].id;
        const db_driver_t *const drv = x->drv;
        x->drv = vs->pdrv;
        x->conn = vs->pconn;
        const int rc = signer_state_of(x, ids, n, true, f, f + n, f + 2 * n);      /* (a read that fails: the poll says it, and the next look asks again) */
        x->conn = NULL;
        x->drv = drv;
        for (; rc == 0 && seen < n && nr < RW_ZONES; seen++)
            if (f[seen] && f[n + seen] && !f[2 * n + seen]) snprintf(name[nr++], DNS_NAME_TEXT_SIZE, "%s", vs->sigw[vs->sigw_at + seen].name);
        vs->sigw_at += rc == 0 ? seen : 0;
        if (nr == RW_ZONES) vs->next_poll = dns_mono_ms();                          /* (more of them, most likely) */
    }
    free(ids);
    free(f);
    for (size_t i = 0; i < nr && ret == 0 && !g_stop; i++) {
        ret = do_load(x, io, KDB_BATCH_ZONE, v->index, name[i], 0, false, false);
        *dirty = true;
        if (ret > 0) {
            auto_set_err(io, slot, true, "cannot read the database", x->errtext[0] ? x->errtext : "the database could not be read");
            break;
        }
    }
    free(name);
    return ret < 0 ? -1 : 0;
}

/* one view: poll when it is due, then make the batch when the coalesce window has ended.  0, or -1 (fatal: stream, stop) */
static int auto_view(ctx_t *x, struct lio *io, const lview_t *v, uint16_t slot, bool *dirty) {
    vstate_t *vs = &io->vst[slot];
    int64_t now = dns_mono_ms();
    uint64_t poll_ms = auto_poll_ms(v);
    if (!vs->pconn) {
        if (now >= vs->open_retry_at) {
            auto_open(io, v, slot, false);
            *dirty = true;
        }
    } else if (now >= vs->next_poll) {
        *dirty = true;
        vs->next_poll = now + (int64_t)poll_ms;
        vs->last_poll = (int64_t)time(NULL);
        uint64_t dv = 0;
        bool repl = false;
        int rc = vs->pdrv->poll_version(vs->pconn, &dv, &repl);
        if (rc != 0) {
            auto_set_err(io, slot, false, "poll failed", vs->pdrv->errmsg(vs->pconn));
            auto_close(vs);                                            /* reopened at the next due time, which then checks for changes */
            vs->open_retry_at = now + (int64_t)poll_ms;
        } else if (repl) {
            lg(LOG_NOTICE, "view '%s': the database file was replaced or removed; reopening and comparing every zone",
               io->vnames[slot]);
            vs->need_full = true;
            auto_close(vs);
            auto_mark(vs, now, v->coalesce_ms, 1);
            auto_open(io, v, slot, true);
        } else {
            vs->perr[0] = '\0';
            if (!vs->dv_valid || dv != vs->dv) {
                vs->dv = dv;
                vs->dv_valid = true;
                auto_changed(vs, v, now);
            }
            if (sigw_look(x, io, v, slot, dirty) != 0) return -1;
        }
    }
    vs = &io->vst[slot];
    if (vs->flush_at && vs->hold_until && dns_mono_ms() < vs->hold_until && dns_mono_ms() >= vs->flush_at) vs->flush_at = vs->hold_until;     /* D3: a big source without a change log */
    if (vs->flush_at && dns_mono_ms() >= vs->flush_at) {
        vs->flush_at = 0;
        int rc = do_load(x, io, KDB_BATCH_AUTO, v->index, NULL, 0, false, vs->need_full);
        if (rc < 0) return -1;
        vs = &io->vst[slot];
        *dirty = true;
        if (rc == 0) {
            vs->pending = 0;
            vs->need_full = false;
            vs->lerr[0] = '\0';
        } else {                                                       /* the database could not be read: try again at the next poll time */
            vs->flush_at = dns_mono_ms() + (int64_t)poll_ms;
            if (vs->flush_at < io->store_retry_at) vs->flush_at = io->store_retry_at;
            auto_set_err(io, slot, true, "cannot read the database", x->errtext[0] ? x->errtext : "the database could not be read");
        }
    }
    return 0;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* multi-server reload requests (B11, release plan 4.8, design 3.7)                                               */
/* ------------------------------------------------------------------------------------------------------------- */
/* PostgreSQL only (a driver with watch_requests).  For every source (schema) whose database has karidns_reload_requests the
 * loader keeps one watcher: a connection of its own that LISTENs karidns_reload (its socket is in the poll set of the main loop)
 * and, every poll-interval, reads the requests with a generation above the last one it applied.  Whether auto reload is on or
 * not.  When the watcher is opened before a load (the startup load, or a load after a change of sources) the highest generation
 * counts as applied: that load covers it.  Requests that arrive together (the coalesce window) are one reload: a request for all
 * zones, a hole in the generations (pruned or rolled back requests), or more than RW_ZONES different zones makes it a diff of the
 * whole source, else the zones listed are reloaded; force is the OR of the requests.  The reload is the one of `karictl
 * reload` (do_load(), kinds diff / zone) for every view that reads the source.  When the BATCH_RESULTs are in, report_status()
 * writes the outcome (every zone loaded, or the zones that failed) to this server's row of karidns_server_status, in a
 * transaction of its own on the watcher's connection (never inside the read snapshot of a load).  The load that follows the
 * opening of a watcher is reported the same way.
 * Nothing here puts the loader into an error state (D-B11-5): a request that cannot be read, a source that cannot be loaded or a
 * status row that cannot be written is logged once (again when the text changes), shown by `karictl dbstatus` and retried; the
 * zones keep being served.  A request is only counted as applied after every view of the source was loaded. */

static const lview_t *rw_view(const struct lio *io, uint16_t index) {
    for (size_t i = 0; i < io->cfg.nviews; i++)
        if (io->cfg.views[i].index == index) return &io->cfg.views[i];
    return NULL;
}

static const lview_t *rw_view0(const struct lio *io, const rw_t *r) { return r->nv ? rw_view(io, r->views[0]) : NULL; }

static uint64_t rw_poll_ms(const struct lio *io, const rw_t *r) {
    const lview_t *v = rw_view0(io, r);
    return v ? auto_poll_ms(v) : 2000;
}

static void rw_set_err(struct lio *io, rw_t *r, bool report, const char *what, const char *msg) {
    char shown[100], text[RW_ERRLEN];
    clean_reason(msg, shown, sizeof(shown));
    snprintf(text, sizeof(text), "%s: %s", what, shown);
    char *dst = report ? r->rerr : r->perr;
    if (strcmp(dst, text) != 0) {                          /* log a condition once, not at every attempt */
        snprintf(dst, RW_ERRLEN, "%s", text);
        const lview_t *v = rw_view0(io, r);
        lg(LOG_WARNING, "view '%s': reload requests: %s", v ? v->name : "?", text);
        io->status_dirty = true;
    }
}

static void rw_close(rw_t *r) {
    if (r->conn) r->drv->close(r->conn);
    r->conn = NULL;
}

static void rw_free(rw_t *r) {
    rw_close(r);
    free(r->source);
    free(r->conninfo);
    free(r->views);
    free(r->rep_text);
    free(r->fail_text);
    free(r->row_text);
    free(r->zbuf);
    memset(r, 0, sizeof(*r));
}

/* the server id: server-id of the database block, else the host name (D-B11-6); io->sid_ok is false when there is none that fits
 * the column (1..64 bytes), and io->sid_why says why */
static void sid_resolve(struct lio *io) {
    char h[256];
    const char *src = io->cfg.server_id, *why = NULL;
    if (!*src) {
        if (gethostname(h, sizeof(h)) != 0) h[0] = '\0';
        h[sizeof(h) - 1] = '\0';
        src = h;
        if (!*src) why = "no server-id is set and the host name is empty";
        else if (strlen(src) > 64) why = "no server-id is set and the host name is longer than 64 bytes";
    } else if (strlen(src) > 64) {
        why = "server-id is longer than 64 bytes";
    }
    if (why) {
        io->sid[0] = '\0';
        io->sid_ok = false;
        snprintf(io->sid_why, sizeof(io->sid_why), "%s", why);
        if (!io->sid_warned) {
            io->sid_warned = true;
            lg(LOG_WARNING, "%s: the outcome of reload requests is not written to karidns_server_status (set server-id in the database block)", why);
        }
        return;
    }
    snprintf(io->sid, sizeof(io->sid), "%s", src);
    io->sid_ok = true;
    io->sid_warned = false;
}

static rw_t *rw_find(struct lio *io, const char *source, const char *conninfo) {
    for (size_t i = 0; i < io->nrw; i++)
        if (streq_n(io->rw[i].source, source) && streq_n(io->rw[i].conninfo, conninfo)) return &io->rw[i];
    return NULL;
}

/* the watcher that serves view v (its source has the tables), or NULL */
static const rw_t *rw_for_view(const struct lio *io, const lview_t *v) {
    for (size_t i = 0; i < io->nrw; i++) {
        const rw_t *r = &io->rw[i];
        if (r->absent || !r->seeded) continue;
        for (size_t k = 0; k < r->nv; k++)
            if (r->views[k] == v->index) return r;
    }
    return NULL;
}

/* Open the connection, look for the tables, LISTEN, and take the position: the highest generation when a load follows
 * (startup_pending), else 0 (whatever the table holds is looked at: one diff, like auto reload that was just switched on); a
 * reopened watcher keeps its position and checks what came meanwhile. */
static bool rw_open(struct lio *io, rw_t *r, bool startup_pending) {
    int64_t now = dns_mono_ms();
    const lview_t *v = rw_view0(io, r);
    uint64_t poll_ms = rw_poll_ms(io, r);
    r->open_retry_at = now + (int64_t)poll_ms;
    if (!v) return false;
    db_source_t src;
    view_source(r->drv, v, &src);
    char err[DB_ERRLEN];
    db_conn_t *c = NULL;
    int rc = r->drv->open(&c, &src, err, sizeof(err));
    if (rc != 0) {
        rw_set_err(io, r, false, "cannot open the database", err);
        return false;
    }
    db_schema_info_t si;
    memset(&si, 0, sizeof(si));
    if ((rc = r->drv->check_schema(c, &si)) != 0) {
        rw_set_err(io, r, false, "cannot check the database", r->drv->errmsg(c));
        r->drv->close(c);
        return false;
    }
    if (!si.has_reload_requests) {                           /* the multi-server tables are optional */
        r->drv->close(c);
        r->absent = true;
        r->open_retry_at = now + RW_ABSENT_MS;
        return false;
    }
    r->absent = false;
    r->has_status = si.has_server_status;
    sid_resolve(io);
    if ((rc = r->drv->watch_requests(c)) == DB_ERR_RETRY) {
        rw_set_err(io, r, false, "cannot listen", r->drv->errmsg(c));
        r->drv->close(c);
        return false;
    }
    if (rc != 0 && !r->listen_noted) {                       /* a standby cannot LISTEN: the timer does it */
        r->listen_noted = true;
        lg(LOG_NOTICE, "view '%s': reload requests: cannot LISTEN karidns_reload (%s); the requests are read every %llu s", v->name,
           r->drv->errmsg(c), (unsigned long long)(poll_ms / 1000));
    }
    if (!r->seeded) {
        if (startup_pending) {
            uint64_t mx = 0;
            if ((rc = r->drv->requests_max(c, &mx, r->last_at)) != 0) {
                rw_set_err(io, r, false, "cannot read the requests", r->drv->errmsg(c));
                r->drv->close(c);
                return false;
            }
            r->last = mx;
            r->startup_seeded = true;
        } else {
            r->last = 0;
            r->flush_at = now;
        }
        r->seeded = true;
        r->applied_ok = true;
    } else {
        r->flush_at = now;                                   /* reopened: what was requested meanwhile */
    }
    r->conn = c;
    r->next_poll = now + (int64_t)poll_ms;
    r->perr[0] = '\0';
    io->status_dirty = true;
    lg(LOG_INFO, "view '%s': reload requests: watching karidns_reload_requests (generation %llu%s)", v->name, (unsigned long long)r->last,
       r->has_status ? "" : "; no karidns_server_status table, the outcome is not written");
    return true;
}

/* top of the loop: the watchers follow the CONFIG (one per source), and the ones that have no connection get one */
static void rw_prepare(struct lio *io, bool load_follows) {
    int64_t now = dns_mono_ms();
    for (size_t i = 0; i < io->nrw; i++) {
        io->rw[i].in_cfg = false;
        io->rw[i].nv = 0;
    }
    const db_driver_t *drv = driver_find(io->cfg.driver);
    for (size_t i = 0; drv && drv->watch_requests && i < io->cfg.nviews; i++) {
        const lview_t *v = &io->cfg.views[i];
        rw_t *r = rw_find(io, v->source, v->conninfo);
        if (!r) {
            if (io->nrw >= RW_MAX) {
                lg(LOG_WARNING, "view '%s': more than %d database sources: reload requests are not watched for it", v->name, RW_MAX);
                continue;
            }
            r = &io->rw[io->nrw];
            memset(r, 0, sizeof(*r));
            r->drv = drv;
            r->applied_ok = true;
            r->source = v->source ? strdup(v->source) : NULL;
            r->conninfo = v->conninfo ? strdup(v->conninfo) : NULL;
            if ((v->source && !r->source) || (v->conninfo && !r->conninfo)) {
                free(r->source);
                free(r->conninfo);
                lg(LOG_ERR, "out of memory");
                continue;
            }
            io->nrw++;
        }
        if (r->nv == r->cv) {
            size_t nc = r->cv ? r->cv * 2 : 4;
            uint16_t *nvw = realloc(r->views, nc * sizeof(*nvw));
            if (!nvw) continue;
            r->views = nvw;
            r->cv = nc;
        }
        r->views[r->nv++] = v->index;
        r->in_cfg = true;
    }
    for (size_t i = 0; i < io->nrw;) {                       /* sources that left the configuration */
        if (io->rw[i].in_cfg) {
            i++;
            continue;
        }
        rw_free(&io->rw[i]);
        memmove(&io->rw[i], &io->rw[i + 1], (io->nrw - i - 1) * sizeof(io->rw[0]));
        io->nrw--;
        memset(&io->rw[io->nrw], 0, sizeof(io->rw[0]));
    }
    for (size_t i = 0; i < io->nrw; i++)
        if (!io->rw[i].conn && now >= io->rw[i].open_retry_at) rw_open(io, &io->rw[i], load_follows);
}

/* 0.8: the database does not have the request that was applied last: it was restored from a backup, or is another one.  Its generations are of another count: those up to `last` that come would be passed over, and the row
 * of this server would say that requests are applied that nobody has made yet.  A dump that is restored while the server runs changes nothing in the identity of the server, and an auto reload may not see it: so the
 * request itself is compared, whenever the requests are read and when the row is written.  Everything begins again: the requests from the first, every zone against its stamp (a full pass) and against what is installed */
static void rw_other(struct lio *io, rw_t *r) {
    const lview_t *v = rw_view0(io, r);
    lg(LOG_WARNING, "view '%s': reload requests: the database does not have the request %llu that was applied last (restored from a backup, or another one): its requests are read from the first, and every zone is compared",
       v ? v->name : "?", (unsigned long long)r->last);
    r->other = true;
    r->last = 0;
    r->last_at[0] = '\0';
    r->rep_pending = r->rep_due = false;
    r->all_at = 0;
    r->applied_ok = false;
    r->flush_at = dns_mono_ms();
    io->status_dirty = true;
    for (size_t k = 0; k < r->nv; k++)
        for (size_t s = 0; s < io->nvn; s++) {
            const lview_t *const w = rw_view(io, r->views[k]);
            if (w && strcasecmp(io->vnames[s], w->name) == 0) io->vst[s].need_full = true;
        }
}

/* write the status row waiting in r (a failure is shown and tried again after RW_RETRY_MS) */
static void rw_try_report(struct lio *io, rw_t *r) {
    if (!r->rep_pending || !r->conn) return;
    db_status_t st = { r->rep_gen, r->rep_ok, r->rep_text, io->sid, r->rep_at[0] ? r->rep_at : NULL };
    int rc = r->drv->report_status(r->conn, &st);
    if (rc == DB_ERR_HISTORY) {
        rw_other(io, r);
        return;
    }
    int64_t now = dns_mono_ms();
    if (rc == 0) {
        r->rep_pending = false;
        r->rep_time = (int64_t)time(NULL);
        if (r->rerr[0]) {
            const lview_t *v = rw_view0(io, r);
            lg(LOG_NOTICE, "view '%s': reload requests: the status row is written again", v ? v->name : "?");
            r->rerr[0] = '\0';
        }
        io->status_dirty = true;
        return;
    }
    rw_set_err(io, r, true, "cannot write karidns_server_status", r->drv->errmsg(r->conn));
    r->report_retry_at = now + RW_RETRY_MS;
    if (rc == DB_ERR_RETRY) {                                /* the connection is gone: reopen (which also checks for new requests) */
        rw_close(r);
        r->open_retry_at = now + (int64_t)rw_poll_ms(io, r);
    }
}

static vstate_t *rw_vst(const struct lio *io, const rw_t *r, size_t k) {
    const lview_t *const v = rw_view(io, r->views[k]);
    for (size_t s = 0; v && s < io->nvn; s++)
        if (strcasecmp(io->vnames[s], v->name) == 0) return &io->vst[s];
    return NULL;
}

/* 0.8: the zones that are not installed, as lines behind the failures of the load: `zone: reason` (refused), `held: zone` (for the signer), `pending: zone` (not yet).  The zones that a request named come first.  What the
 * row has no room for is counted in a line `... and N more` of the same kind: any zone can be one of them, so a named zone that was found installed is said as well then (`served: zone`): the signer, which waits
 * for one, asks for it by name when neither is there.  Returns whether anything is not installed. */
typedef struct { char *text; size_t o, cap, lines; } svt_t;
static bool sv_line(svt_t *t, const char *pre, const char *name, const char *why) {
    char shown[300], reason[260];
    fz_escape(name, strlen(name), shown, sizeof(shown));
    reason[0] = '\0';
    if (why) fz_escape(why, strlen(why), reason, sizeof(reason));
    const size_t l = strlen(pre) + strlen(shown) + (why ? 2 + strlen(reason) : 0) + 1;
    if (t->lines >= FZ_REPORT_LINES || t->o + l + SV_TAIL > t->cap) return false;
    t->o += (size_t)snprintf(t->text + t->o, t->cap - t->o, "%s%s%s%s%s", t->o ? "\n" : "", pre, shown, why ? ": " : "", reason);
    t->lines++;
    return true;
}
static bool sv_text(const struct lio *io, const rw_t *r, char *text, size_t cap) {
    static const uint8_t kinds[3] = { KDB_SV_REFUSED, KDB_SV_HELD, KDB_SV_PENDING };
    static const char *const pre[3] = { "", "held: ", "pending: " };
    size_t n = 0, more[3] = { 0, 0, 0 };
    bool scan = false;
    for (size_t k = 0; k < r->nv; k++) {
        const vstate_t *const vs = rw_vst(io, r, k);
        if (!vs) continue;
        n += vs->nsv;
        scan = scan || vs->sv_scan;
    }
    if (!n && !scan) return false;
    if (strlen(text) + SV_TAIL >= cap) {                     /* (the failures fill the row: its last lines give way to the counts) */
        text[cap - SV_TAIL - 24] = '\0';
        char *const nl = strrchr(text, '\n');
        snprintf(nl ? nl : text, 24, "%s... and more", nl ? "\n" : "");
    }
    svt_t t = { .text = text, .o = strlen(text), .cap = cap };
    for (int named = 1; named >= 0; named--) {
        for (int kd = 0; kd < 3; kd++)
            for (size_t k = 0; k < r->nv; k++) {
                const vstate_t *const vs = rw_vst(io, r, k);
                for (size_t i = 0; vs && i < vs->nsv; i++) {
                    const struct sv *const e = &vs->sv[i];
                    const uint8_t st = e->state == SV_NEW ? KDB_SV_PENDING : e->state;
                    if (e->named == (named != 0) && st == kinds[kd] && !sv_line(&t, pre[kd], e->name, kd == 0 ? (e->why ? e->why : "refused") : NULL)) more[kd]++;
                }
            }
        if (named && (scan || n > FZ_REPORT_LINES / 2 || t.o > cap / 4)) {
            const size_t had = t.lines;                      /* (these do not count as lines of the zones that are not installed) */
            t.lines = 0;
            for (size_t k = 0; k < r->nv; k++) {
                const vstate_t *const vs = rw_vst(io, r, k);
                for (unsigned i = 0; vs && i < SV_OK; i++)
                    if (vs->sv_ok[i].name && t.o < cap / 2) (void)sv_line(&t, "served: ", vs->sv_ok[i].name, NULL);
            }
            t.lines = had;
        }
    }
    for (int kd = 0; kd < 3; kd++)
        if (more[kd]) t.o += (size_t)snprintf(text + t.o, cap - t.o, "%s%s... and %zu more", t.o ? "\n" : "", pre[kd], more[kd]);
    if (scan) snprintf(text + t.o, cap - t.o, "%spending: ... and zones that are not looked at yet", t.o ? "\n" : "");
    return true;
}

/* the outcome of generation gen: remember it and write it.  text: the zones that failed (r->fail_text) and the ones that are not installed (more: there are some) */
static void rw_report(struct lio *io, rw_t *r, uint64_t gen, const char *text, bool more) {
    const bool ok = r->fail_ok && !more;
    r->rep_due = false;
    r->row_at = dns_mono_ms();
    snprintf(r->row_text, FZ_REPORT_BYTES + 1, "%s", text);
    r->applied_ok = ok;
    io->status_dirty = true;
    sid_resolve(io);
    if (!io->sid_ok) {                                       /* sid_resolve() has warned (once); dbstatus says why */
        r->rep_pending = false;
        snprintf(r->rerr, sizeof(r->rerr), "the status row is not written: %s", io->sid_why);
        return;
    }
    if (!r->has_status) {
        r->rep_pending = false;
        rw_set_err(io, r, true, "the status row is not written", "this database has no karidns_server_status table");
        return;
    }
    if (!r->rep_text && !(r->rep_text = malloc(FZ_REPORT_BYTES + 1))) {
        r->rep_pending = false;
        lg(LOG_ERR, "out of memory");
        return;
    }
    snprintf(r->rep_text, FZ_REPORT_BYTES + 1, "%s", text);
    r->rep_gen = gen;
    snprintf(r->rep_at, sizeof(r->rep_at), "%s", r->last_at);      /* (gen is r->last) */
    r->rep_ok = ok;
    r->rep_pending = true;
    rw_try_report(io, r);
}

/* a request batch under construction */
typedef struct {
    uint64_t rows;
    bool all, force, all_asked;                              /* all_asked: a request of every zone (all is also set when the requests overflowed: RW_ZONES zones, a gap) */
    size_t nz;
    char (*zone)[DNS_NAME_TEXT_SIZE];                        /* RW_ZONES canonical names */
    unsigned nbad;
    char bad[4][260];                                        /* the first invalid zone names (printable) */
} rq_batch_t;

/* a load that covers the requests up to r->last ended: its failures.  The row is written when the Backend has said what became of the zones (rw_look()).  false: out of memory */
static bool rw_applied(rw_t *r, bool ok, const char *text) {
    if (!r->fail_text) r->fail_text = malloc(FZ_REPORT_BYTES + 1);
    if (!r->row_text) r->row_text = calloc(1, FZ_REPORT_BYTES + 1);
    if (!r->fail_text || !r->row_text) {
        lg(LOG_ERR, "out of memory");
        return false;
    }
    snprintf(r->fail_text, FZ_REPORT_BYTES + 1, "%s", text);
    r->fail_ok = ok;
    r->rep_due = true;
    return true;
}

/* Is the row to be written: a generation was applied, or what is not installed changed?  Not before the first answer about a zone that was just asked for, or while every zone is looked at.  A row that still names zones
 * is written once a second at most, so that a big reload does not write it for every body.  Returns the time of the next look, 0: none (an answer of the Backend comes first) */
static int64_t rw_look(struct lio *io, rw_t *r) {
    if (!r->fail_text || !r->row_text || r->last == 0 || (!r->rep_due && r->sv_seen == io->sv_changes)) return 0;
    for (size_t k = 0; k < r->nv; k++) {
        const vstate_t *const vs = rw_vst(io, r, k);
        if (!vs || !io->cfg.store_proto || !io->cfg.served) continue;
        if (vs->sv_scan && !vs->sv_full && vs->sv_tries == 0) return 0;
        for (size_t i = 0; i < vs->nsv; i++)
            if (vs->sv[i].state == SV_NEW) return 0;
    }
    char full[FZ_REPORT_BYTES + 1];
    snprintf(full, sizeof(full), "%s", r->fail_text);
    const bool more = sv_text(io, r, full, sizeof(full));
    const bool other = strcmp(full, r->row_text) != 0;
    const int64_t due = r->row_at + SV_ROW_MS;
    if (!r->rep_due && other && more && dns_mono_ms() < due) return due;
    r->sv_seen = io->sv_changes;
    if (r->rep_due || other) rw_report(io, r, r->last, full, more);
    return 0;
}

/* The questions to the Backend (sv_named(), above): one at a time, of the views in turn.  Without them (`store none`, or a Backend that does not answer them) a body is in the batch before its BATCH_RESULT, or was refused
 * in it, and what is not installed is what waits for the signer on the loader's own list.  *next: when to look again at the latest.  0, or -1 (fatal) */
static int sv_run(ctx_t *x, struct lio *io, int64_t *next) {
    const bool asks = io->cfg.store_proto && io->cfg.served;
    const int64_t now = dns_mono_ms();
    if (asks && io->sv_seq) return 0;                        /* (the answer wakes the loop) */
    const size_t from = asks ? io->sv_slot + 1 : 0;
    for (size_t n = 0; n < io->nvn; n++) {
        const size_t slot = (from + n) % io->nvn;
        vstate_t *const vs = &io->vst[slot];
        if (!vs->nsv && !vs->sv_scan) continue;
        const lview_t *v = NULL;
        for (size_t i = 0; i < io->cfg.nviews; i++)
            if (strcasecmp(io->cfg.views[i].name, io->vnames[slot]) == 0) v = &io->cfg.views[i];
        if (!v || !rw_for_view(io, v)) {                     /* (the view, or the table of the requests, is gone: nobody is told) */
            sv_clear(io, vs);
            continue;
        }
        if (!asks) {
            for (size_t i = vs->nsv; i-- > 0;) {
                if (!sigw_has(vs, vs->sv[i].id)) sv_del(io, vs, &vs->sv[i], true);
                else if (sv_state(io, vs, &vs->sv[i], KDB_SV_HELD, NULL, 0) != 0) return -1;
            }
            bool all = true;
            for (size_t i = 0; vs->sv_scan && i < vs->nsigw && all; i++) {
                if (!vs->sigw[i].name || vs->sigw[i].id <= vs->sv_id || sv_find(vs, vs->sigw[i].id)) continue;
                char canon[DNS_NAME_TEXT_SIZE];
                if (vs->nsv >= SV_MAX) {
                    all = false;
                } else {
                    struct sv *const e = sv_put(io, vs, vs->sigw[i].id, pdns_canonical_zone_name(vs->sigw[i].name, canon) ? canon : vs->sigw[i].name);
                    if (!e) return -1;
                    e->state = KDB_SV_HELD;
                    vs->sv_id = e->id;
                }
            }
            if (all) vs->sv_scan = vs->sv_force = false;
            continue;
        }
        if (now < vs->sv_next) {
            if (vs->sv_next < *next) *next = vs->sv_next;
            continue;
        }
        if (!vs->nsv) vs->sv_full = false;                   /* (the list is empty: the look at every zone goes on) */
        const bool all = vs->sv_scan && !vs->sv_full;
        io->sv_sk = false;
        io->sv_all = all;
        io->sv_slot = slot;
        io->sv_epoch = vs->sv_epoch;
        io->sv_nq = 0;
        (void)kdb_enc_begin(&x->enc, KDB_T_SERVED_ASK);
        (void)kdb_enc_u64(&x->enc, 1, io->sv_last + 1);
        (void)kdb_enc_str(&x->enc, 2, v->name);
        if (all) (void)kdb_enc_u32(&x->enc, 3, vs->sv_pos);
        if (vs->sv_at >= vs->nsv) vs->sv_at = 0;
        for (size_t i = vs->sv_at; !all && i < vs->nsv && io->sv_nq < KDB_SERVED_MAX; i++) {
            const struct sv *const e = &vs->sv[i];
            const uint8_t fl = (uint8_t)((e->stamped ? KDB_EF_STAMPED : 0) | (e->force ? KDB_EF_FORCE : 0));
            (void)kdb_enc_nest_begin(&x->enc, 4);
            (void)kdb_enc_i64(&x->enc, 1, e->id);
            (void)kdb_enc_name(&x->enc, 2, e->name);
            (void)kdb_enc_u64(&x->enc, 3, e->gen);
            (void)kdb_enc_u64(&x->enc, 4, e->at);
            if (fl) (void)kdb_enc_u8(&x->enc, 5, fl);
            (void)kdb_enc_nest_end(&x->enc);
            io->sv_q[io->sv_nq].id = e->id;
            io->sv_q[io->sv_nq].gen = e->gen;
            io->sv_q[io->sv_nq].at = e->at;
            io->sv_q[io->sv_nq++].force = e->force;
        }
        io->sv_seq = ++io->sv_last;                          /* (before the write, which can read the answer of nothing else) */
        if (kdb_enc_end(&x->enc) != 0 || send_enc(x) != 0) return -1;
        return 0;
    }
    return 0;
}

/* `store none`: the zones of the requests that wait for the signer (the others are in the batch, whole or refused).  false: out of memory */
static bool sv_none(struct lio *io, vstate_t *vs, const rq_batch_t *b) {
    for (size_t i = 0; vs && i < vs->nsigw; i++) {
        char canon[DNS_NAME_TEXT_SIZE];
        if (!vs->sigw[i].name || !pdns_canonical_zone_name(vs->sigw[i].name, canon)) continue;
        bool hit = false;
        for (size_t z = 0; !hit && z < b->nz; z++) hit = names_equal(b->zone[z], canon);
        if (hit && sv_named(io, vs, vs->sigw[i].id, canon, false, 0, 0, false) != 0) return false;
    }
    return true;
}

static int rq_row(void *ud, const db_reload_row_t *row) {
    rq_batch_t *b = ud;
    b->rows++;
    if (row->force) b->force = true;
    if (!row->zone) {
        b->all = b->all_asked = true;
        return 0;
    }
    char canon[DNS_NAME_TEXT_SIZE];
    if (!pdns_canonical_zone_name(row->zone, canon)) {       /* untrusted text: never hand it to a one-zone load as it is */
        if (b->nbad < 4) clean_reason(row->zone, b->bad[b->nbad], sizeof(b->bad[0]));
        b->nbad++;
        return 0;
    }
    if (b->all) return 0;
    for (size_t i = 0; i < b->nz; i++)
        if (names_equal(b->zone[i], canon)) return 0;
    if (b->nz >= RW_ZONES) {
        b->all = true;
        return 0;
    }
    snprintf(b->zone[b->nz++], DNS_NAME_TEXT_SIZE, "%s", canon);
    return 0;
}

/* Read the requests above r->last; when there are some, reload and report.  0, or -1 (fatal: stream, memory, stop). */
static int rw_process(ctx_t *x, struct lio *io, rw_t *r) {
    int64_t now = dns_mono_ms();
    uint64_t poll_ms = rw_poll_ms(io, r);
    if (!r->zbuf && !(r->zbuf = calloc(RW_ZONES, DNS_NAME_TEXT_SIZE))) {
        lg(LOG_ERR, "out of memory");
        return -1;
    }
    rq_batch_t bs;
    memset(&bs, 0, sizeof(bs));
    bs.zone = r->zbuf;
    rq_batch_t *b = &bs;
    uint64_t maxg = r->last;
    char maxat[DB_REQ_AT];
    bool gap = false, other = false;
    int rc = r->drv->reload_requests(r->conn, r->last, r->last_at, rq_row, b, &maxg, maxat, &gap, &other);
    if (rc == 0 && other) {
        rw_other(io, r);
        maxg = 0;
        rc = r->drv->reload_requests(r->conn, 0, "", rq_row, b, &maxg, maxat, &gap, &other);
    }
    if (rc != 0) {
        rw_set_err(io, r, false, "cannot read the requests", r->drv->errmsg(r->conn));
        if (rc == DB_ERR_RETRY) {
            rw_close(r);
            r->open_retry_at = now + (int64_t)poll_ms;
        } else {
            r->flush_at = now + (int64_t)poll_ms;
        }
        goto out;
    }
    if (r->other) {                                          /* (the requests of the backup are done with one comparison of every zone, whatever they said; the ones made since are among them) */
        b->all = true;
        b->force = false;
        b->nbad = 0;
    } else if (b->rows == 0) {
        r->perr[0] = '\0';
        goto out;
    }
    if (gap) b->all = true;                                  /* requests between were pruned or rolled back: do not guess */
    /* 0.8: requests of single zones are applied at once: a zone of the signer that somebody changes all the time is caught by a change in every coalesce window.  Only a reload of every zone waits for
     * others (its rows are read again then) */
    if (b->all && !r->other) {
        const lview_t *vc = rw_view0(io, r);
        if (!r->all_at) r->all_at = now + (vc ? (int64_t)vc->coalesce_ms : 0);
        if (now < r->all_at) {
            r->flush_at = r->all_at;
            goto out;
        }
    }
    r->all_at = 0;
    fz_reset(&io->fz, true);
    static const char bad_name_reason[] = "not a valid zone name; the request is ignored";    /* (sizeof - 1: the length of the text, not a count written by hand) */
    for (unsigned i = 0; i < b->nbad && i < 4; i++)
        fz_add(&io->fz, r->views[0], b->bad[i], bad_name_reason, sizeof(bad_name_reason) - 1);
    int fail = 0;
    for (size_t vi = 0; vi < r->nv && !fail && !g_stop; vi++) {
        int lrc = 0;
        if (b->all) {
            x->sigw_keep = !b->all_asked;                    /* (0.7: one-zone requests that overflowed do not release the zones that still wait for the signer) */
            if (x->sigw_keep && vi == 0 && !r->other) lg(LOG_NOTICE, "more than %d zones in the reload requests, or a gap in them: every zone is compared; the zones that wait for karidns-signer stay held", RW_ZONES);
            lrc = do_load(x, io, KDB_BATCH_DIFF, (int)r->views[vi], NULL, 0, b->force, r->other);
            x->sigw_keep = false;
        } else {
            x->sv_ask = io->cfg.store_proto;
            for (size_t zi = 0; zi < b->nz && lrc == 0; zi++)
                lrc = do_load(x, io, KDB_BATCH_ZONE, (int)r->views[vi], b->zone[zi], 0, b->force, false);
            x->sv_ask = false;
            if (lrc == 0 && !io->cfg.store_proto && !sv_none(io, rw_vst(io, r, vi), b)) {
                lg(LOG_ERR, "out of memory");
                lrc = -1;
            }
        }
        if (lrc < 0) {
            io->fz.on = false;
            return -1;
        }
        if (lrc > 0) fail = 1;
    }
    io->fz.on = false;
    if (g_stop) return -1;                                   /* told to stop between two loads: nothing is counted as applied */
    if (fail) {                                              /* the position stays: the same requests are read again */
        rw_set_err(io, r, false, "cannot read the database", x->errtext[0] ? x->errtext : "the database could not be read");
        r->flush_at = dns_mono_ms() + (int64_t)poll_ms;
        goto out;
    }
    r->last = maxg;
    snprintf(r->last_at, sizeof(r->last_at), "%s", maxat);
    r->other = false;
    r->perr[0] = '\0';
    for (size_t k = 0; b->all && k < r->nv; k++)
        if (rw_vst(io, r, k)) sv_look_all(io, rw_vst(io, r, k), b->force);
    char text[FZ_REPORT_BYTES + 1];
    bool ok;
    fz_report(&io->fz, r->views, r->nv, text, &ok);
    const lview_t *v0 = rw_view0(io, r);
    lg(LOG_INFO, "view '%s': reload request(s) up to generation %llu applied (%s%s%s)", v0 ? v0->name : "?", (unsigned long long)maxg,
       b->all ? "all zones" : "listed zones", b->force ? ", force" : "", ok ? "" : "; some zones failed");
    if (!rw_applied(r, ok, text)) return -1;
out:
    return 0;
}

/* before a load: collect the failures when a watcher waits for the outcome of the load that follows its opening */
static void rw_collect_begin(struct lio *io) {
    bool any = false;
    for (size_t i = 0; i < io->nrw; i++)
        if (io->rw[i].startup_seeded) any = true;
    fz_reset(&io->fz, any);
}

/* after a successful load: report its outcome for the watchers that were opened before it */
static void rw_load_report(struct lio *io) {
    for (size_t i = 0; i < io->nrw; i++) {
        rw_t *r = &io->rw[i];
        if (!r->startup_seeded) continue;
        r->startup_seeded = false;
        if (!r->conn || r->last == 0) continue;              /* no request was ever made: there is nothing to say */
        char text[FZ_REPORT_BYTES + 1];
        bool ok;
        fz_report(&io->fz, r->views, r->nv, text, &ok);
        for (size_t k = 0; k < r->nv; k++)                    /* (what is not installed after a start is an older version, whatever asked for it) */
            if (rw_vst(io, r, k)) sv_look_all(io, rw_vst(io, r, k), false);
        if (!rw_applied(r, ok, text)) io->failed = true;
    }
    io->fz.on = false;
}

/* a notification (or a dead connection) on the watcher's socket */
static void rw_ready(struct lio *io, size_t ri) {
    if (ri >= io->nrw || !io->rw[ri].conn) return;
    rw_t *r = &io->rw[ri];
    bool changed = false;
    int rc = r->drv->drain_notifications(r->conn, &changed);
    int64_t now = dns_mono_ms();
    if (rc != 0) {
        rw_set_err(io, r, false, "the connection was lost", r->drv->errmsg(r->conn));
        rw_close(r);
        r->open_retry_at = now + (int64_t)rw_poll_ms(io, r);
        return;
    }
    if (changed) r->flush_at = now;                          /* (what is read then decides whether others are waited for: rw_process()) */
}

/* the request step of the loop, after the startup batch: 0, or -1 (fatal) */
static int rw_run(ctx_t *x, struct lio *io) {
    if (io->have_newcfg) return 0;                           /* a CONFIG is waiting: adopt it first */
    for (size_t i = 0; i < io->nrw && !g_stop; i++) {
        rw_t *r = &io->rw[i];
        int64_t now = dns_mono_ms();
        if (!rw_view0(io, r)) continue;
        if (!r->conn) {
            if (now >= r->open_retry_at) rw_open(io, r, false);
        } else if (now >= r->next_poll) {                    /* the safety net: read the table even when no notification came */
            r->next_poll = now + (int64_t)rw_poll_ms(io, r);
            if (!r->flush_at) r->flush_at = now;
        }
        if (r->conn && r->flush_at && dns_mono_ms() >= r->flush_at) {
            r->flush_at = 0;
            if (rw_process(x, io, r) != 0) return -1;
        }
        if (r->conn && r->rep_pending && dns_mono_ms() >= r->report_retry_at) rw_try_report(io, r);
        if (io->eof || io->failed) return 0;
    }
    io->sv_wake = INT64_MAX;
    if (sk_run(x, io) != 0 || sv_run(x, io, &io->sv_wake) != 0) return -1;
    for (size_t i = 0; i < io->nrw && !g_stop; i++) {
        const int64_t t = rw_look(io, &io->rw[i]);
        if (t && t < io->sv_wake) io->sv_wake = t;
    }
    return 0;
}

/* AUTO_STATUS: what `karictl dbstatus` shows for each view that has auto reload on or whose source has reload requests */
static int auto_send_status(ctx_t *x, struct lio *io) {
    bool any = false;
    if (kdb_enc_begin(&x->enc, KDB_T_AUTO_STATUS) != 0) return -1;
    for (size_t i = 0; i < io->cfg.nviews; i++) {
        const lview_t *v = &io->cfg.views[i];
        const rw_t *r = rw_for_view(io, v);
        bool au = v->auto_reload != 0;
        if (!au && !r) continue;
        int slot = vslot_get(io, v->name);
        if (slot < 0) return -1;
        vstate_t *vs = &io->vst[slot];
        sigw_clean(vs);
        const char *err = !au ? "" : vs->lerr[0] ? vs->lerr : vs->perr;
        any = true;
        if (kdb_enc_nest_begin(&x->enc, 1) != 0 || kdb_enc_u16(&x->enc, 1, v->index) != 0 ||
            kdb_enc_u64(&x->enc, 2, au ? (uint64_t)vs->last_poll : 0) != 0 ||
            kdb_enc_u64(&x->enc, 3, au && vs->seq_valid ? vs->seq : 0) != 0 || kdb_enc_u32(&x->enc, 4, au ? vs->pending : 0) != 0 ||
            (err[0] && kdb_enc_str(&x->enc, 5, err) != 0) ||
            kdb_enc_u8(&x->enc, 6, (uint8_t)((au ? KDB_AS_AUTO : 0) | (r ? KDB_AS_REQ : 0))) != 0)
            return -1;
        if (r) {
            const char *rerr = r->rerr[0] ? r->rerr : r->perr;
            if ((io->sid_ok && kdb_enc_str(&x->enc, 7, io->sid) != 0) || kdb_enc_u64(&x->enc, 8, r->last) != 0 ||
                kdb_enc_u8(&x->enc, 9, r->applied_ok ? 1 : 0) != 0 || (rerr[0] && kdb_enc_str(&x->enc, 10, rerr) != 0) ||
                kdb_enc_u64(&x->enc, 11, (uint64_t)r->rep_time) != 0)
                return -1;
        }
        if (vs->nsigw) {                                         /* item C: the zones that wait for the signer, and the first few names */
            char list[240] = "";
            unsigned more = 0;
            for (size_t k = 0; k < vs->nsigw; k++) db_list_add(list, sizeof(list), &more, vs->sigw[k].name);
            if (more > 6) {
                size_t l = strlen(list);
                snprintf(list + l, sizeof(list) - l, ", and %u more", more - 6);
            }
            if (kdb_enc_u32(&x->enc, 12, (uint32_t)(vs->nsigw > UINT32_MAX ? UINT32_MAX : vs->nsigw)) != 0 || kdb_enc_str(&x->enc, 13, list) != 0) return -1;
        }
        if (kdb_enc_nest_end(&x->enc) != 0) return -1;
    }
    if (!any || kdb_enc_end(&x->enc) != 0) {
        kdb_enc_reset(&x->enc);
        return any ? -1 : 0;
    }
    return send_enc(x);
}

/* send the AUTO_STATUS when something it shows changed */
static int status_flush(ctx_t *x, struct lio *io) {
    if (!io->status_dirty || g_stop) return 0;
    io->status_dirty = false;
    if (auto_send_status(x, io) != 0) {
        lg(LOG_ERR, "cannot write the output: %s", strerror(errno));
        return -1;
    }
    return 0;
}

/* the auto reload step of the loop, after the startup batch: 0, or -1 (fatal) */
static int auto_run(ctx_t *x, struct lio *io) {
    bool dirty = false;
    if (io->have_newcfg) return 0;                                     /* a CONFIG is waiting: adopt it first (view indexes, settings) */
    for (size_t i = 0; i < io->cfg.nviews && !g_stop; i++) {
        const lview_t *v = &io->cfg.views[i];
        if (!v->auto_reload) continue;
        int slot = vslot_get(io, v->name);
        if (slot < 0) {
            lg(LOG_ERR, "out of memory");
            return -1;
        }
        if (auto_view(x, io, v, (uint16_t)slot, &dirty) != 0) return -1;
        if (io->eof || io->failed) return 0;                           /* the main loop ends */
    }
    if (dirty) io->status_dirty = true;                                 /* sent by status_flush() once the request step has run too */
    return 0;
}

/* milliseconds until the next poll / coalesce deadline / reopen of any view with auto reload on, at most `limit` */
static int auto_wait_ms(const struct lio *io, int limit) {
    int64_t now = dns_mono_ms();
    for (size_t i = 0; i < io->cfg.nviews; i++) {
        const lview_t *v = &io->cfg.views[i];
        if (!v->auto_reload) continue;
        for (size_t s = 0; s < io->nvn; s++) {
            if (strcasecmp(io->vnames[s], v->name) != 0) continue;
            const vstate_t *vs = &io->vst[s];
            int64_t t = vs->pconn ? vs->next_poll : vs->open_retry_at;
            if (vs->flush_at && vs->flush_at < t) t = vs->flush_at;
            int64_t left = t - now;
            if (left < 0) left = 0;
            if (left < limit) limit = (int)left;
        }
    }
    for (size_t i = 0; i < io->nrw; i++) {                           /* B11: the request watchers */
        const rw_t *r = &io->rw[i];
        int64_t t = r->conn ? r->next_poll : r->open_retry_at;
        if (r->conn && r->flush_at && r->flush_at < t) t = r->flush_at;
        if (r->conn && r->rep_pending && r->report_retry_at < t) t = r->report_retry_at;
        int64_t left = t - now;
        if (left < 0) left = 0;
        if (left < limit) limit = (int)left;
    }
    if (io->nrw && io->sv_wake < now + limit) limit = io->sv_wake > now ? (int)(io->sv_wake - now) : 0;
    return limit;
}

/* B10: the poll set of the main loop, io->pfs[0..n): the stream to the Backend, then the connections of the views with auto
 * reload on whose driver notifies (PostgreSQL LISTEN; wait_fd() is -1 for SQLite3, which is polled by timer).  A readable
 * connection makes its view due at once.  Returns n, or 0 on out of memory. */
static size_t auto_fds(struct lio *io, bool watch) {
    if (io->cpfs < 1 + io->nvn + RW_MAX) {
        size_t nc = 1 + io->nvn + RW_MAX + 8;
        struct pollfd *np = realloc(io->pfs, nc * sizeof(*np));
        if (!np) return 0;
        io->pfs = np;
        size_t *ns = realloc(io->pfs_slot, nc * sizeof(*ns));
        if (!ns) return 0;
        io->pfs_slot = ns;
        io->cpfs = nc;
    }
    io->pfs[0].fd = io->fd;
    io->pfs[0].events = POLLIN;
    io->pfs[0].revents = 0;
    size_t n = 1;
    for (size_t s = 0; watch && s < io->nvn; s++) {
        vstate_t *vs = &io->vst[s];
        if (!vs->pconn || !vs->pdrv->wait_fd) continue;
        int wfd = vs->pdrv->wait_fd(vs->pconn);
        if (wfd < 0) continue;
        io->pfs[n].fd = wfd;
        io->pfs[n].events = POLLIN;
        io->pfs[n].revents = 0;
        io->pfs_slot[n] = s;
        n++;
    }
    for (size_t i = 0; watch && i < io->nrw; i++) {                  /* B11: the connections that LISTEN karidns_reload */
        rw_t *r = &io->rw[i];
        if (!r->conn || !r->drv->wait_fd) continue;
        int wfd = r->drv->wait_fd(r->conn);
        if (wfd < 0) continue;
        io->pfs[n].fd = wfd;
        io->pfs[n].events = POLLIN;
        io->pfs[n].revents = 0;
        io->pfs_slot[n] = RW_FD_BASE + i;
        n++;
    }
    return n;
}

static int run_stream(int fd) {
    struct lio *io = calloc(1, sizeof(*io));
    uint8_t *body = malloc(KDB_MAX_BODY);
    if (!io || !body) {
        lg(LOG_ERR, "out of memory");
        return EXIT_ERROR;
    }
    io->fd = fd;
    io->body = body;
    kdb_framer_init(&io->fr, KDB_FROM_BACKEND, body, KDB_MAX_BODY);
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.io = io;
    kdb_enc_init(&x.enc);
    kdb_hotl_init(&io->hot_asm);
    kdb_hotl_init(&io->hot_fresh);
    kdb_hotl_init(&io->hot_cur);
    hot_file_load(io);                         /* D1a step 7: the hot list of the last run */
    int status = EXIT_OK;
    char drvs[128];
    drivers_csv(drvs, sizeof(drvs));

    /* HELLO -> CONFIG -> INVENTORY_REQ -> INVENTORY ... INVENTORY_END (design 1.4) */
    if (send_hello(&x, drvs, (uint32_t)getpid()) != 0) {
        status = g_stop ? EXIT_OK : EXIT_ERROR;
        goto done;
    }
    lg(LOG_INFO, "karidns-dbloader %s: HELLO sent (drivers: %s)", KARIDNS_VERSION, drvs);
    if (io_wait_for(io, &io->have_newcfg) != 0) goto stopped;
    cfg_free(&io->cfg);
    io->cfg = io->newcfg;
    memset(&io->newcfg, 0, sizeof(io->newcfg));
    io->have_cfg = true;
    io->have_newcfg = false;
    if (!adopt_views(io)) {
        lg(LOG_ERR, "out of memory");
        status = EXIT_ERROR;
        goto done;
    }
    if (!driver_find(io->cfg.driver)) {
        lg(LOG_ERR, "driver %s is not compiled into this loader (compiled in: %s)", io->cfg.driver, drvs);
        status = EXIT_ERROR;
        goto done;
    }
    fetch_thread_start();
    if (io->cfg.store_proto) {                 /* 0.7 WP7a: no inventory; the cursors of the views came with the CONFIG */
        lg(LOG_INFO, "the store protocol is on: the loader lists the zones (MANIFEST) or follows the change log (CHANGES); it keeps no inventory");
    } else {
        if (kdb_enc_begin(&x.enc, KDB_T_INVENTORY_REQ) != 0 || kdb_enc_end(&x.enc) != 0 || send_enc(&x) != 0) goto stopped;
        if (io_wait_for(io, &io->inv_end) != 0) goto stopped;
        lg(LOG_INFO, "inventory received: %llu zone(s) at the Backend", (unsigned long long)io->inv_entries);
    }

    bool startup_done = false, retry_pending = false;
    int64_t retry_at = 0;
    unsigned backoff = 1;
    bool need_load = true;                     /* the startup batch */
    bool reconcile = true;                     /* the first load compares every zone with the inventory (digest) */
    while (!g_stop) {
        if (io->failed) {
            status = EXIT_ERROR;
            goto done;
        }
        if (atomic_load(&g_fetch_died)) {          /* D1a: the fetch stream is gone for good; the supervisor starts a loader with a new pair of streams (said at done:) */
            status = EXIT_ERROR;
            goto done;
        }
        if (io->eof) goto stopped;
        if (io->have_newcfg) {                 /* a reload of karidns.conf: read again only if the sources changed */
            bool diff = !cfg_load_equal(&io->cfg, &io->newcfg) || io->newcfg_over;
            io->newcfg_over = false;
            const bool sw_off = io->cfg.signer_wait && !io->newcfg.signer_wait;       /* (read before cfg_free) */
            cfg_free(&io->cfg);
            io->cfg = io->newcfg;
            memset(&io->newcfg, 0, sizeof(io->newcfg));
            io->have_newcfg = false;
            if (!adopt_views(io)) {
                lg(LOG_ERR, "out of memory");
                status = EXIT_ERROR;
                goto done;
            }
            if (diff) {
                lg(LOG_NOTICE, "the database sources changed; comparing every zone with the Backend's");
                need_load = true;
                reconcile = true;
                for (size_t s = 0; s < io->nvn; s++) auto_close(&io->vst[s]);     /* B9: reopened below, before the load */
                if (io->cfg.store_proto)                                          /* the new sources have their own cursors: the CONFIG's are looked at again */
                    for (size_t s = 0; s < io->nvn; s++) {
                        io->vst[s].st_init = false;
                        vs_cursor(&io->vst[s], io->vst[s].seq, false);
                        io->vst[s].ident_len = 0;
                    }
            } else if (sw_off) {                   /* review of 2026-12-11 R1-1: `signer-wait no` alone is no change of the sources, but the zones held for the signer are let go by a pass: made now, not at the next change */
                size_t held = 0;
                for (size_t s = 0; s < io->nvn; s++) held += sigw_count(&io->vst[s]);
                if (held) {
                    lg(LOG_NOTICE, "signer-wait is no now: reading the %zu zone(s) that waited for karidns-signer", held);
                    need_load = true;
                }
            }
        }
        uint64_t load_req = 0;
        bool lforce = false;
        fev_drain(io, -1);                   /* the zones the fetch thread served since the last turn (at most a second ago: the poll below times out) */
        sigw_stuck_check(io);                  /* 0.7 signer-wait: a signer that keeps zones waiting is said */
        if (startup_done && !io->have_newcfg && !io->eof && sk_run(&x, io) != 0) {      /* (its question goes out before the requests below: they can let go the zones that wait now) */
            if (g_stop || io->eof) goto stopped;
            status = EXIT_ERROR;
            goto done;
        }
        if (io->again) {                       /* D1a: zones the Backend wants whole (SEND_BODY) */
            io->again = false;
            need_load = true;
        }
        if (io->reload_all) {                  /* karictl reload: a diff of every source (one-zone requests stay queued) */
            io->reload_all = false;
            load_req = io->all_req_id;
            io->all_req_id = 0;
            lforce = io->cfg.store_proto && io->all_force;       /* the store protocol: reload -force lists every zone again */
            x.whole_force = io->all_force;
            io->all_force = false;
            x.sigw_keep = !io->all_asked;                       /* (0.7: the queue of one-zone requests overflowed: the zones that still wait for the signer stay held) */
            if (x.sigw_keep) lg(LOG_NOTICE, "more than %d reload requests at once: every zone is compared; the zones that wait for karidns-signer stay held", LREQ_MAX);
            io->all_asked = false;
            need_load = true;
        }
        if (retry_pending && dns_mono_ms() >= retry_at) {
            retry_pending = false;
            need_load = true;
        }
        auto_prepare(io, need_load);
        rw_prepare(io, need_load);                  /* B11: before the load, so that the generation it covers is the one read here */
        if (need_load) {
            need_load = false;
            rw_collect_begin(io);
            int rc = do_load(&x, io, startup_done ? KDB_BATCH_DIFF : KDB_BATCH_STARTUP, -1, NULL, load_req, lforce, reconcile);
            x.sigw_keep = x.whole_force = false;
            if (rc < 0) {
                /* (the Backend closed the first stream while a batch waited for its result or a message was being written (EPIPE, stream_write()): the end of the loader as at the
                 * top of the loop, not an error; the same for the steps below) */
                if (g_stop || io->eof) goto stopped;
                status = EXIT_ERROR;
                goto done;
            }
            if (rc == 0) {
                startup_done = true;
                reconcile = false;
                backoff = 1;
                rw_load_report(io);
            } else {
                io->fz.on = false;                           /* a database error: retry with backoff, do not crash (design 1.2) */
                retry_pending = true;
                retry_at = dns_mono_ms() + (int64_t)backoff * 1000;
                if (retry_at < io->store_retry_at) retry_at = io->store_retry_at;
                if (!io->store_quiet) lg(LOG_WARNING, "retrying in %lld s", (long long)((retry_at - dns_mono_ms() + 999) / 1000));
                if (backoff < 30) backoff *= 2;
            }
        }
        if (startup_done && !io->warm_sent && !io->have_newcfg) {          /* D1a step 7: the zones of the state file, once, between batches */
            io->warm_sent = true;
            if (warm_send(&x, io) != 0) {
                if (g_stop || io->eof) goto stopped;
                status = EXIT_ERROR;
                goto done;
            }
        }
        size_t ndone = 0;
        while (ndone < io->nreq && !g_stop && !io->have_newcfg) {      /* (a CONFIG is waiting: it is taken first, the request may be for it) */
            const lreq_t r = io->req[ndone++];
            int vi = -1;
            bool vauto = false;
            for (size_t i = 0; i < io->cfg.nviews; i++)
                if (strcmp(io->cfg.views[i].name, r.view) == 0) { vi = io->cfg.views[i].index; vauto = io->cfg.views[i].auto_reload; }
            x.refused = r.refused;
            const int rc = do_load(&x, io, KDB_BATCH_ZONE, vi >= 0 ? vi : IDX_SLOTS, vi >= 0 ? r.zone : NULL, r.id, r.force, false);      /* (a view that left: an empty batch is the answer) */
            x.refused = false;
            if (rc < 0) {
                if (g_stop || io->eof) goto stopped;
                status = EXIT_ERROR;
                goto done;
            }
            /* a batch that the Backend's store could not record: the view's auto reload repeats it.  Without auto reload the next load that is asked for does (need_full), and flush_at
             * stays 0: auto_prepare() takes it for auto reload that was turned off */
            for (size_t i = 0; rc > 0 && vauto && io->store_retry_at && i < io->nvn; i++)
                if (strcmp(io->vnames[i], r.view) == 0 && !io->vst[i].flush_at) io->vst[i].flush_at = io->store_retry_at;
        }
        memmove(&io->req[0], &io->req[ndone], (io->nreq - ndone) * sizeof(io->req[0]));
        io->nreq -= ndone;
        if (startup_done && auto_run(&x, io) != 0) {
            if (g_stop || io->eof) goto stopped;
            status = EXIT_ERROR;
            goto done;
        }
        if (startup_done && hot_run(&x, io) != 0) {
            if (g_stop || io->eof) goto stopped;
            status = EXIT_ERROR;
            goto done;
        }
        if (startup_done && (rw_run(&x, io) != 0 || status_flush(&x, io) != 0)) {
            if (g_stop || io->eof) goto stopped;
            status = EXIT_ERROR;
            goto done;
        }
        int timeout = 1000;
        if (retry_pending) {
            int64_t left = retry_at - dns_mono_ms();
            if (left < 0) left = 0;
            if (left < timeout) timeout = (int)left;
        }
        if (startup_done) timeout = auto_wait_ms(io, timeout);
        if (io->reload_all || io->again || io->nreq || io->have_newcfg) timeout = 0;     /* a request that came in during the load above is done now, not after the poll */
        size_t npf = auto_fds(io, startup_done);
        if (npf == 0) {
            lg(LOG_ERR, "out of memory");
            status = EXIT_ERROR;
            goto done;
        }
        int r = poll(io->pfs, (nfds_t)npf, timeout);
        if (r < 0 && errno != EINTR) {
            lg(LOG_ERR, "poll: %s", strerror(errno));
            status = EXIT_ERROR;
            goto done;
        }
        if (r > 0) {
            for (size_t i = 1; i < npf; i++) {
                if (!io->pfs[i].revents) continue;
                if (io->pfs_slot[i] >= RW_FD_BASE) rw_ready(io, io->pfs_slot[i] - RW_FD_BASE);     /* B11: a reload request */
                else io->vst[io->pfs_slot[i]].next_poll = 0;      /* a notification (or a dead connection): look now */
            }
            if (io->pfs[0].revents) io_pump(io);
        }
    }
stopped:
    if (g_stop) lg(LOG_NOTICE, "stopping on a signal");
    else if (io->eof) lg(LOG_NOTICE, "the Backend closed the stream; exiting");
    else if (io->failed) status = EXIT_ERROR;
done:
    if (atomic_load(&g_fetch_died) && !g_stop) {      /* (here, so that it is said, and the status is the error, also when a load or a wait was cut short: stream_write(), io_wait_for()) */
        lg(LOG_ERR, "the fetch stream is gone; exiting so that the supervisor restarts the loader");
        status = EXIT_ERROR;
    }
    fetch_thread_stop();
    kdb_hotl_free(&io->hot_asm);
    kdb_hotl_free(&io->hot_fresh);
    kdb_hotl_free(&io->hot_cur);
    ctx_view_reset(&x);
    kdb_enc_free(&x.enc);
    for (size_t i = 0; i < io->nrw; i++) rw_free(&io->rw[i]);
    cfg_free(&io->cfg);
    cfg_free(&io->newcfg);
    io_free_views(io);
    free(body);
    free(io);
    return status;
}

static int stream_main(int fd) {
    /* Check the stream before anything opens a descriptor of its own: openlog(LOG_NDELAY) takes the lowest free
     * number, so with an unused fd the log socket itself would pass a later "is it a socket" test. The supervisor's
     * stream is a SOCK_STREAM socketpair (design 1.2); the log socket is a datagram socket. */
    struct stat st;
    int stype = 0;
    socklen_t slen = sizeof(stype);
    if (fstat(fd, &st) != 0 || !S_ISSOCK(st.st_mode) ||
        getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &slen) != 0 || stype != SOCK_STREAM) {
        fprintf(stderr, "karidns-dbloader: file descriptor %d is not a stream socket\n", fd);
        return EXIT_USAGE;
    }
    if (g_fetch_fd >= 0) {                  /* D1a: the same for the fetch stream; without a usable one the loader runs without it */
        stype = 0;
        slen = sizeof(stype);
        if (fstat(g_fetch_fd, &st) != 0 || !S_ISSOCK(st.st_mode) || getsockopt(g_fetch_fd, SOL_SOCKET, SO_TYPE, &stype, &slen) != 0 ||
            stype != SOCK_STREAM) {
            fprintf(stderr, "karidns-dbloader: file descriptor %d (--fetch-fd) is not a stream socket; running without the fetch stream\n", g_fetch_fd);
            g_fetch_fd = -1;
        }
    }
    g_stream_mode = true;
    openlog("karidns-dbloader", LOG_PID | LOG_NDELAY | (g_log_stderr ? 0 : LOG_PERROR), LOG_DAEMON);   /* (with --log-stderr syslog is only the fallback: no copy on stderr) */
    if (g_log_stderr) klog_set_hook(loader_klog_hook);
    lgd(1, "stream mode: stream on descriptor %d, fetch stream %s, state file %s, messages %s, debug level %d", fd, g_fetch_fd >= 0 ? "yes" : "no",
        g_state_file ? g_state_file : "none", g_log_stderr ? "to stderr" : "to syslog", atomic_load_explicit(&g_debug, memory_order_relaxed));
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_term;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);          /* no SA_RESTART: a signal interrupts poll() / write() */
    sigaction(SIGINT, &sa, NULL);
    /* The supervisor starts us with these ignored, so that a "pkill -HUP karidns" cannot kill a loader that has not
     * got here yet.  Reload requests come from the Backend as RELOAD_REQ, never as a signal. */
    signal(SIGHUP, SIG_IGN);
    signal(SIGUSR1, SIG_IGN);
    signal(SIGUSR2, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) {
        lg(LOG_ERR, "cannot set the stream non-blocking: %s", strerror(errno));
        return EXIT_ERROR;
    }
    if (g_fetch_fd >= 0) {
        int ff = fcntl(g_fetch_fd, F_GETFL, 0);
        if (ff < 0 || fcntl(g_fetch_fd, F_SETFL, ff | O_NONBLOCK) != 0) {
            lg(LOG_ERR, "cannot set the fetch stream non-blocking: %s; running without it", strerror(errno));
            g_fetch_fd = -1;
        }
    }
    return run_stream(fd);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* command line                                                                                                   */
/* ------------------------------------------------------------------------------------------------------------- */

static void usage(FILE *fp) {
    char drv[128];
    drivers_list(drv, sizeof(drv));
    fprintf(fp,
        "karidns-dbloader %s - reads PowerDNS 5.1 tables and writes the KDB1 zone stream of the KariDNS Backend\n"
        "\n"
        "usage:\n"
        "  karidns-dbloader --dump OUT --driver DRIVER --database-file PATH [options]\n"
        "  karidns-dbloader --dump OUT --driver postgresql --conninfo-file FILE [--schema NAME] [options]\n"
        "  karidns-dbloader -s FD                    (stream mode; started by karidns, not by hand)\n"
        "  karidns-dbloader --drivers                (print the compiled-in drivers, one per line)\n"
        "  karidns-dbloader --check --driver DRIVER --database-file PATH [options]       (read only; what `karicheck db` runs)\n"
        "  karidns-dbloader --check --driver postgresql --conninfo-file FILE [--schema NAME] [options]\n"
        "\n"
        "Dump mode writes the stream exactly as the loader sends it to the Backend: HELLO, BATCH_BEGIN (startup), per\n"
        "zone ZONE_BEGIN / ZONE_IMAGE... / ZONE_END (or ZONE_FAILED with the reason), BATCH_END.  Zones come in\n"
        "domains.id order, so two runs on the same database write the same bytes (the HELLO carries pid 0).\n"
        "Stream mode (-s FD) is what karidns runs: FD is a socket to the Backend.  The loader sends HELLO, waits for the\n"
        "CONFIG of the Backend (databases, limits) and its inventory (the zones it has), then sends the startup batch: it\n"
        "reads every zone, and sends those the Backend does not have or has in another version (same digest = not sent).\n"
        "On RELOAD_REQ (karictl reload) it compares the databases with the inventory (new zones, other serial, zones listed\n"
        "in the change log table karidns_changes, zones the Backend refused; ZONE_DELETE for zones that left the database),\n"
        "or reads one zone (karictl reload ZONE [force]); a change of the configured sources compares everything again.\n"
        "With auto-reload yes it also polls PRAGMA data_version of each database every poll-interval seconds and, a coalesce\n"
        "window after the first change, sends one batch of kind auto with the same comparison (docs/karidns.md).\n"
        "It logs to syslog and ends when the Backend closes the stream or on SIGTERM / SIGINT; SIGHUP is ignored.\n"
        "--check (what `karicheck db` runs) reads the same tables through the same code, sends nothing, writes nothing to the database,\n"
        "and prints what is wrong or odd as lines of the check protocol on standard output (dns_db_checkproto.h): the schema, every zone\n"
        "(the reader's errors with records.id, the zone checks of `karicheck zone`), the settings texts, the views a zone is mapped to.\n"
        "Run it as the user the loader runs as (karicheck does that for root); its output is meant to be read by karicheck.\n"
        "\n"
        "options:\n"
        "  --dump OUT          write the stream to the file OUT (\"-\" = standard output)\n"
        "  --driver DRIVER     database driver; compiled in: %s\n"
        "  --database-file F   sqlite3: the database file; it must be in WAL mode.  The name is used byte for byte\n"
        "                      ('%%XX' is not decoded); a name starting with \"file:\" is refused (write ./file:...)\n"
        "  --conninfo-file F   postgresql: the file holding the libpq connection string (owned by the user running the loader,\n"
        "                      mode 0600 or 0400; its content is never logged)\n"
        "  --schema NAME       postgresql: the schema that holds the tables (default: the search_path of the role)\n"
        "  --view-index N      view index in ZONE_BEGIN / ZONE_FAILED (0..65535, default 0)\n"
        "  --zone NAME         dump only this zone (read with one query per zone instead of the bulk scan)\n"
        "  --default-ttl N     TTL for a records.ttl that is NULL (1..2147483647, default 3600)\n"
        "  --loader-threads N  1..16, default 1.  N workers, each with its own connection, read and convert disjoint sets of\n"
        "                      zones; the output is written in domains.id order whatever N is, so the bytes are the same\n"
        "  --map-view NAME     keep only the zones karidns_domain_views maps to the view NAME (a domain without a row is kept):\n"
        "                      what a view that uses the shared source of a server gets (docs/karidns.md)\n"
        "  --check             check mode (see above); no --dump.  Exit status 0: nothing wrong, 1: errors found, 3 / 4 as below\n"
        "  --auto-reload       with --check: auto-reload is on, so the change log triggers are required\n"
        "  --server-id ID      with --check (postgresql): the server-id of the configuration\n"
        "  --ecs-tag NAME      with --check: a tag of options { ecs-tags }; repeatable (records may name it)\n"
        "  --location-tag NAME with --check: a tag of options { location-tags }; repeatable\n"
        "  --max-zone-records N, --max-zone-bytes N   with --check: the limits of the database block\n"
        "  --state-file PATH   with -s: the file the hot list is kept in (D1a: database { loader-state-file }); with --check: check that the loader can use it\n"
        "  --log-stderr        with -s: write the messages to stderr as \"<N>[DB] text\" lines (N = syslog priority; karidns reads them and logs them in the\n"
        "                      `database` category) instead of syslog; a debug message is \"<7:L>[DB] text\" (L = its debug level)\n"
        "  --debug N           the debug level, 0..99 (default 0): debug messages up to it are written.  karidns passes the level in force\n"
        "                      (karidns -d, karictl trace); in stream mode the Backend changes it later.  Never a password, never conninfo\n"
        "  --zone-checks LIST  with --check: the check-* severities, name=fail|warn|ignore,... (names, dup-records, integrity, mx, mx-cname, sibling,\n"
        "                      spf, srv-cname, svcb, wildcard)\n"
        "  --version           print the version\n"
        "  -h, --help          this text\n"
        "\n"
        "exit status:\n"
        "  0  every zone was written\n"
        "  1  the stream is complete but some zones went out as ZONE_FAILED (reason on stderr)\n"
        "  2  usage error (nothing was read)\n"
        "  3  error: database, schema, output or memory; the output file is removed\n"
        "  4  transient database error (busy); try again\n"
        "\n"
        "examples:\n"
        "  karidns-dbloader --dump /tmp/zones.kdb --driver sqlite3 --database-file /var/db/karidns/zones.sqlite3\n"
        "  karidns-dbloader --dump - --driver sqlite3 --database-file zones.sqlite3 --zone example.test | od -c | head\n"
        "  karidns-dbloader --dump /tmp/view1.kdb --driver sqlite3 --database-file view1.sqlite3 --view-index 1 --default-ttl 300\n"
        "  karidns-dbloader --dump /tmp/zones.kdb --driver postgresql --conninfo-file " KARIDNS_CONFDIR "/database.conf --schema pdns\n",
        KARIDNS_VERSION, drv);
}

static bool parse_u64(const char *s, uint64_t min, uint64_t max, uint64_t *out) {
    uint64_t v;
    if (!dns_parse_uint(s, max, &v) || v < min) return false;
    *out = v;
    return true;
}

static bool parse_uint(const char *s, unsigned long min, unsigned long max, unsigned long *out) {
    uint64_t v;
    if (!parse_u64(s, min, max, &v)) return false;
    *out = (unsigned long)v;
    return true;
}

int main(int argc, char **argv) {
    dns_thread_name("kd-loader");
    static const struct option longopts[] = {
        { "dump", required_argument, NULL, 'd' },          { "driver", required_argument, NULL, 'D' },
        { "database-file", required_argument, NULL, 'f' }, { "conninfo-file", required_argument, NULL, 'c' },
        { "schema", required_argument, NULL, 'S' },        { "view-index", required_argument, NULL, 'v' },
        { "zone", required_argument, NULL, 'z' },          { "default-ttl", required_argument, NULL, 't' },
        { "loader-threads", required_argument, NULL, 'j' }, { "version", no_argument, NULL, 'V' },
        { "drivers", no_argument, NULL, 'L' },             { "map-view", required_argument, NULL, 'm' },
        { "check", no_argument, NULL, 1001 },              { "auto-reload", no_argument, NULL, 1002 },
        { "server-id", required_argument, NULL, 1003 },    { "ecs-tag", required_argument, NULL, 1004 },
        { "location-tag", required_argument, NULL, 1005 }, { "max-zone-records", required_argument, NULL, 1006 },
        { "max-zone-bytes", required_argument, NULL, 1007 },
        { "zone-checks", required_argument, NULL, 1008 },
        { "fetch-fd", required_argument, NULL, 1009 },
        { "state-file", required_argument, NULL, 1010 },
        { "log-stderr", no_argument, NULL, 1011 },
        { "debug", required_argument, NULL, 1012 },
        { "help", no_argument, NULL, 'h' },                { NULL, 0, NULL, 0 }
    };
    const char *dump = NULL, *driver = NULL, *dbfile = NULL, *conninfo = NULL, *schema = NULL, *zone = NULL, *map_view = NULL;
    const char *stream_fd = NULL, *fetch_fd_arg = NULL;
    const char *state_file_arg = NULL;
    unsigned long view = 0, ttl = 0, threads = 1, v, max_records = 0;
    uint64_t max_bytes = 0;
    bool check = false, chk_auto = false;                 // B12
    const char *chk_server_id = NULL, *chk_zone_checks = NULL;
    const char *chk_ecs[256], *chk_loc[256];
    int n_chk_ecs = 0, n_chk_loc = 0;
    /* 0.7: KARIDNS_NOSYSLOG=1 (the test switch of the server, dns_log.h klog_syslog_text()): what would go to syslog goes to standard error
     * only, as the LOG_PERROR copy, in every mode (stream mode without --log-stderr, the fallback of a closed pipe, the shared code's messages
     * in dump and check mode).  A supervised loader has a cleared environment and --log-stderr: it is not affected. */
    klog_nosyslog_from_env("karidns-dbloader");
    const char *aging_env = getenv("KARIDNS_FETCH_AGING_MS");                 /* (a test switch, see FQ_AGING_MS) */
    const char *share_env = getenv("KARIDNS_FETCH_SHARE_MS");
    if (share_env) {
        unsigned long sv = 0;
        if (parse_uint(share_env, 0, 86400000, &sv)) g_fq_bg_share_ms = (int64_t)sv;
    }
    if (aging_env) {
        unsigned long av;
        if (parse_uint(aging_env, 1, 3600000, &av)) g_fq_aging_ms = (int64_t)av;
    }
#ifdef KARIDNS_TEST_EVICT
    const char *delay_env = getenv("KARIDNS_TEST_FETCH_DELAY_MS");            /* (the test builds only, see g_test_fetch_delay_ms) */
    if (delay_env) {
        unsigned long dv;
        if (parse_uint(delay_env, 0, 10000, &dv)) g_test_fetch_delay_ms = (int64_t)dv;
    }
    const char *ff_env = getenv("KARIDNS_TEST_FILL_FAIL");                    /* (the test builds only, see g_test_fill_fail) */
    g_test_fill_fail = ff_env && strcmp(ff_env, "1") == 0;
#endif
    const char *stuck_env = getenv("KARIDNS_SIGNER_STUCK_MS");                /* (a test switch, see SIGW_STUCK_MS) */
    if (stuck_env) {
        unsigned long sv;
        if (parse_uint(stuck_env, 1, 86400000, &sv)) g_sigw_stuck_ms = (int64_t)sv;
    }
    int ch;
    while ((ch = getopt_long(argc, argv, "hs:", longopts, NULL)) != -1) {
        switch (ch) {
        case 'd': dump = optarg; break;
        case 'D': driver = optarg; break;
        case 'f': dbfile = optarg; break;
        case 'c': conninfo = optarg; break;
        case 'S': schema = optarg; break;
        case 's': stream_fd = optarg; break;
        case 'z': zone = optarg; break;
        case 'm': map_view = optarg; break;
        case 'v':
            if (!parse_uint(optarg, 0, 65535, &view)) {
                fprintf(stderr, "karidns-dbloader: --view-index must be 0..65535\n");
                return EXIT_USAGE;
            }
            break;
        case 't':
            if (!parse_uint(optarg, 1, PDNS_MAX_TTL, &ttl)) {
                fprintf(stderr, "karidns-dbloader: --default-ttl must be 1..%u\n", PDNS_MAX_TTL);
                return EXIT_USAGE;
            }
            break;
        case 'j':
            if (!parse_uint(optarg, 1, 16, &threads)) {
                fprintf(stderr, "karidns-dbloader: --loader-threads must be 1..16\n");
                return EXIT_USAGE;
            }
            break;
        case 1001: check = true; break;
        case 1002: chk_auto = true; break;
        case 1003: chk_server_id = optarg; break;
        case 1004:
        case 1005:
            if (ch == 1004 ? n_chk_ecs >= 256 : n_chk_loc >= 256) {
                fprintf(stderr, "karidns-dbloader: at most 256 --ecs-tag and 256 --location-tag\n");
                return EXIT_USAGE;
            }
            if (ch == 1004) chk_ecs[n_chk_ecs++] = optarg;
            else chk_loc[n_chk_loc++] = optarg;
            break;
        case 1008: chk_zone_checks = optarg; break;
        case 1009: fetch_fd_arg = optarg; break;
        case 1010: state_file_arg = optarg; break;
        case 1011: g_log_stderr = true; break;
        case 1012:
            if (!parse_uint(optarg, 0, 99, &v)) {
                fprintf(stderr, "karidns-dbloader: --debug must be a debug level from 0 to 99\n");
                return EXIT_USAGE;
            }
            atomic_store_explicit(&g_debug, (int)v, memory_order_relaxed);
            break;
        case 1006:
            if (!parse_uint(optarg, 2, 4294967295ul, &max_records)) {
                fprintf(stderr, "karidns-dbloader: --max-zone-records must be 2..4294967295\n");
                return EXIT_USAGE;
            }
            break;
        case 1007:
            if (!parse_u64(optarg, 65535, 1ull << 36, &max_bytes)) {
                fprintf(stderr, "karidns-dbloader: --max-zone-bytes must be 65535..68719476736\n");
                return EXIT_USAGE;
            }
            break;
        case 'L':
            for (size_t i = 0; k_drivers[i]; i++) printf("%s\n", k_drivers[i]->name);
            return EXIT_OK;
        case 'V': printf("karidns-dbloader %s\n", KARIDNS_VERSION); return EXIT_OK;
        case 'h': usage(stdout); return EXIT_OK;
        default: usage(stderr); return EXIT_USAGE;
        }
    }
    if (optind != argc) {
        fprintf(stderr, "karidns-dbloader: unexpected argument '%s'\n", argv[optind]);
        usage(stderr);
        return EXIT_USAGE;
    }
    if (stream_fd) {
        if (!parse_uint(stream_fd, 0, 1u << 20, &v)) {
            fprintf(stderr, "karidns-dbloader: -s needs a file descriptor number\n");
            return EXIT_USAGE;
        }
        if (dump || driver || dbfile || conninfo || schema || zone || map_view || check) {
            fprintf(stderr, "karidns-dbloader: -s cannot be combined with the dump options\n");
            return EXIT_USAGE;
        }
        if (fetch_fd_arg) {
            unsigned long fv;
            if (!parse_uint(fetch_fd_arg, 0, 1u << 20, &fv) || fv == v) {
                fprintf(stderr, "karidns-dbloader: --fetch-fd needs a file descriptor number other than the one of -s\n");
                return EXIT_USAGE;
            }
            g_fetch_fd = (int)fv;
        }
        g_state_file = state_file_arg;
        return stream_main((int)v);
    }
    if (fetch_fd_arg) {
        fprintf(stderr, "karidns-dbloader: --fetch-fd is for -s\n");
        return EXIT_USAGE;
    }
    if (g_log_stderr) {
        fprintf(stderr, "karidns-dbloader: --log-stderr is for -s\n");
        return EXIT_USAGE;
    }
    if (state_file_arg && !check) {
        fprintf(stderr, "karidns-dbloader: --state-file is for -s and --check\n");
        return EXIT_USAGE;
    }
    g_state_file = state_file_arg;                       // --check looks at it (chk_state_file)
    if (check && (dump || zone || map_view)) {
        fprintf(stderr, "karidns-dbloader: --check cannot be combined with --dump, --zone or --map-view\n");
        return EXIT_USAGE;
    }
    if (!check && (chk_auto || chk_server_id || chk_zone_checks || n_chk_ecs || n_chk_loc || max_records || max_bytes)) {
        fprintf(stderr, "karidns-dbloader: --auto-reload, --server-id, --ecs-tag, --location-tag, --max-zone-records, --max-zone-bytes and --zone-checks are for --check\n");
        return EXIT_USAGE;
    }
    if ((!dump && !check) || !driver) {
        fprintf(stderr, "karidns-dbloader: --dump (or --check) and --driver are required\n");
        usage(stderr);
        return EXIT_USAGE;
    }
    const db_driver_t *drv = driver_find(driver);
    if (!drv) {
        char list[128];
        drivers_list(list, sizeof(list));
        if (strcmp(driver, "postgresql") == 0 || strcmp(driver, "sqlite3") == 0)
            fprintf(stderr, "karidns-dbloader: driver %s is not available in this build (%s; compiled in: %s)\n", driver,
                    strcmp(driver, "postgresql") == 0 ? "built without DB_DRIVERS=postgresql" : "built without DB_DRIVERS=sqlite3",
                    list);
        else
            fprintf(stderr, "karidns-dbloader: unknown driver '%s' (compiled in: %s)\n", driver, list);
        return EXIT_USAGE;
    }
    if (strcmp(drv->name, "sqlite3") == 0 && !dbfile) {
        fprintf(stderr, "karidns-dbloader: driver sqlite3 needs --database-file\n");
        return EXIT_USAGE;
    }
    if (strcmp(drv->name, "sqlite3") == 0 && (conninfo || schema)) {
        fprintf(stderr, "karidns-dbloader: --conninfo-file and --schema are for the postgresql driver\n");
        return EXIT_USAGE;
    }
    if (strcmp(drv->name, "postgresql") == 0 && !conninfo) {
        fprintf(stderr, "karidns-dbloader: driver postgresql needs --conninfo-file\n");
        return EXIT_USAGE;
    }
    if (strcmp(drv->name, "postgresql") == 0 && dbfile) {
        fprintf(stderr, "karidns-dbloader: --database-file is for the sqlite3 driver\n");
        return EXIT_USAGE;
    }

    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.drv = drv;
    x.view = (uint16_t)view;
    x.opts.default_ttl = (uint32_t)ttl;
    x.nthreads = (uint32_t)threads;
    x.map_view = map_view;
    kdb_enc_init(&x.enc);
    if (check) {                       /* B12: one source, read only, the findings as lines of the check protocol on standard output */
        x.check = true;
        x.nthreads = 1;
        x.opts.max_records = max_records;
        x.opts.max_zone_bytes = max_bytes;
        x.chk_opts.auto_reload = chk_auto;
        x.chk_opts.server_id = chk_server_id;
        ecs_tag_def_t *tags = calloc((size_t)n_chk_ecs + (size_t)n_chk_loc + 1, sizeof(*tags));
        if (!tags) {
            fprintf(stderr, "karidns-dbloader: out of memory\n");
            return EXIT_ERROR;
        }
        for (int i = 0; i < n_chk_ecs; i++) tags[i].tag = (char *)chk_ecs[i];       /* the zone checks only compare the names */
        for (int i = 0; i < n_chk_loc; i++) tags[n_chk_ecs + i].tag = (char *)chk_loc[i];
        x.chk_ecs = tags;
        x.chk_necs = n_chk_ecs;
        x.chk_loc = tags + n_chk_ecs;
        x.chk_nloc = n_chk_loc;
        if (chk_zone_checks) {
            char perr[200];
            if (zone_lint_policy_parse(chk_zone_checks, x.chk_pol, &x.chk_names, perr, sizeof(perr)) != 0) {
                fprintf(stderr, "karidns-dbloader: --zone-checks: %s\n", perr);
                free(tags);
                return EXIT_USAGE;
            }
            x.chk_have_pol = true;
        }
        g_chk_out = stdout;
        setvbuf(stdout, NULL, _IOLBF, 0);
        db_source_t csrc = { drv->name, dbfile, conninfo, schema, 0, false };
        int cst = run_check(&x, &csrc);
        fprintf(stdout, "M\t%u\t%llu\n", x.chk_zones, (unsigned long long)atomic_load(&g_chk_records));       /* 0.7 P-F: the zones and records read (karicheck db: what the database needs in memory) */
        fprintf(stdout, "R\t%u\t%u\t%u\n", x.chk_zones, g_chk_errors, g_chk_warnings);
        if (fflush(stdout) != 0 && cst < EXIT_ERROR) cst = EXIT_ERROR;
        ctx_view_reset(&x);
        kdb_enc_free(&x.enc);
        free(tags);
        return cst;
    }
    bool to_stdout = strcmp(dump, "-") == 0;
    /* A file that is replaced (or does not exist yet) is written under a temporary name beside it and renamed when the dump is complete: a dump that
     * fails leaves the earlier file as it was (and makes none).  A symbolic link is followed: the file it names is replaced the same way, the link stays.
     * The new file has the mode and, where the user may set them, the owner and group of the file it replaces; a file that did not exist is made 0644
     * (less the umask).  A device or a FIFO is written as it is and never removed.  Never written in place (review Z-5): a regular file whose temporary
     * name does not fit PATH_MAX, and a link to nothing, are errors. */
    char tmp[PATH_MAX] = "", real[PATH_MAX];
    const char *target = dump;
    bool use_tmp = false, have_old = false;
    struct stat ds;
    if (!to_stdout) {
        const char *why = NULL;
        bool regular = false;                                 /* (replaced through a temporary file: a regular file, or none yet) */
        if (lstat(dump, &ds) != 0) {
            if (errno == ENOENT) regular = true;
            else why = strerror(errno);
        } else if (S_ISLNK(ds.st_mode)) {
            if (!realpath(dump, real)) {
                why = errno == ENOENT ? "a symbolic link to a file that does not exist" : strerror(errno);
            } else if (stat(real, &ds) != 0) {
                why = strerror(errno);
            } else {
                target = real;
                regular = have_old = S_ISREG(ds.st_mode);
            }
        } else {
            regular = have_old = S_ISREG(ds.st_mode);
        }
        if (!why && regular) {
            if (snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", target, (long)getpid()) >= (int)sizeof(tmp)) why = "the path is too long for the temporary name of the dump";
            else use_tmp = true;
        }
        if (why) {
            fprintf(stderr, "karidns-dbloader: cannot create %s: %s\n", dump, why);
            return EXIT_ERROR;
        }
    }
    if (use_tmp) {
        int dfd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, have_old ? 0600 : 0644);
        bool ok = dfd >= 0;
        if (ok && have_old) {
            (void)!fchown(dfd, ds.st_uid, ds.st_gid);         /* (best effort: a user who is not root keeps the group only when it is one of theirs) */
            ok = fchmod(dfd, ds.st_mode & 0777) == 0;
        }
        x.out = ok ? fdopen(dfd, "wb") : NULL;
        if (dfd >= 0 && !x.out) {
            int e = errno;
            close(dfd);
            unlink(tmp);
            errno = e;
        }
    } else {
        x.out = to_stdout ? stdout : fopen(target, "wb");
    }
    if (!x.out) {
        fprintf(stderr, "karidns-dbloader: cannot create %s: %s\n", dump, strerror(errno));
        return EXIT_ERROR;
    }
    db_source_t src = { drv->name, dbfile, conninfo, schema, 0, false };
    int status = run_dump(&x, &src, zone);
    if (x.out && (fflush(x.out) != 0 || ferror(x.out)) && status < EXIT_ERROR) {
        fprintf(stderr, "karidns-dbloader: cannot write the output: %s\n", strerror(errno));
        status = EXIT_ERROR;
    }
    if (!to_stdout && fclose(x.out) != 0 && status < EXIT_ERROR) {
        fprintf(stderr, "karidns-dbloader: cannot write the output: %s\n", strerror(errno));
        status = EXIT_ERROR;
    }
    if (use_tmp) {
        if (status < EXIT_ERROR && rename(tmp, target) != 0) {
            fprintf(stderr, "karidns-dbloader: cannot create %s: %s\n", dump, strerror(errno));
            status = EXIT_ERROR;
        }
        if (status >= EXIT_ERROR) unlink(tmp);
    }                                                         /* (a device or a FIFO is not ours to remove) */
    ctx_view_reset(&x);
    kdb_enc_free(&x.enc);
    return status;
}
