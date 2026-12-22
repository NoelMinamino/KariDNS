#include "dns_utils.h"

/* The logging front end of the library (dns_log.h): the klog_ and logev_ entry points.  The server's channel runtime is src/server/core/dns_log.c. */

#ifndef _WIN32
/* ---- the entry points of the operational log (dns_log.h) ---- */
#include <errno.h>
#include <stdarg.h>
#include <syslog.h>
#include <unistd.h>
#include "dns_logcat.h"
#include "dns_log.h"
#undef syslog   /* the calls below are the real syslog() (or the unit test's stub), not kdns_syslog() */

/* Written once, before the threads exist (the server installs it at start-up); null = no routing. */
static _Atomic(klog_hook_t) g_klog_hook;

void klog_set_hook(klog_hook_t hook) {
  atomic_store_explicit(&g_klog_hook, hook, memory_order_release);
}

const char *const log_category_names[LOGC_COUNT] = {
  [LOGC_DEFAULT] = "default", [LOGC_GENERAL] = "general", [LOGC_SSLKEYLOG] = "sslkeylog", [LOGC_NOTIFY] = "notify",
  [LOGC_DATABASE] = "database", [LOGC_SECURITY] = "security", [LOGC_DNSSEC] = "dnssec", [LOGC_RESOLVER] = "resolver",
  [LOGC_XFER_IN] = "xfer-in", [LOGC_XFER_OUT] = "xfer-out", [LOGC_DISPATCH] = "dispatch", [LOGC_LAME_SERVERS] = "lame-servers",
  [LOGC_EDNS_DISABLED] = "edns-disabled", [LOGC_RPZ] = "rpz", [LOGC_RATE_LIMIT] = "rate-limit", [LOGC_CNAME] = "cname",
  [LOGC_SPILL] = "spill", [LOGC_DNSTAP] = "dnstap", [LOGC_ZONELOAD] = "zoneload", [LOGC_NSID] = "nsid",
  [LOGC_RPZ_PASSTHRU] = "rpz-passthru", [LOGC_CLIENT] = "client", [LOGC_NETWORK] = "network", [LOGC_UPDATE] = "update",
  [LOGC_QUERIES] = "queries", [LOGC_UPDATE_SECURITY] = "update-security", [LOGC_QUERY_ERRORS] = "query-errors",
  [LOGC_TRUST_ANCHOR_TELEMETRY] = "trust-anchor-telemetry", [LOGC_SERVE_STALE] = "serve-stale", [LOGC_RESPONSES] = "responses",
  [LOGC_CONFIG] = "config", [LOGC_UNMATCHED] = "unmatched",
};

int log_category_from_name(const char *name) {
  if (!name) return -1;
  for (int i = 0; i < LOGC_COUNT; i++)
    if (strcmp(name, log_category_names[i]) == 0) return i;
  return -1;
}

/* syslog() understands %m (the text of errno); vsnprintf() does not everywhere.  Expand it first (a '%' inside the text is doubled).
 * A format too long to expand is left as it is. */
size_t klog_vformat(char *buf, size_t n, const char *fmt, va_list ap, int saved_errno) {
  if (!buf || n == 0) return 0;
  char fbuf[KLOG_MSG_MAX];
  const char *f = fmt;
  if (strstr(fmt, "%m") && strlen(fmt) < sizeof(fbuf) / 2) {
    size_t o = 0;
    for (const char *p = fmt; *p && o + 2 < sizeof(fbuf); p++) {
      if (p[0] == '%' && p[1] == '%') {
        fbuf[o++] = '%';
        fbuf[o++] = '%';
        p++;
      } else if (p[0] == '%' && p[1] == 'm') {
        for (const char *e = strerror(saved_errno); *e && o + 3 < sizeof(fbuf); e++) {
          if (*e == '%') fbuf[o++] = '%';
          fbuf[o++] = *e;
        }
        p++;
      } else {
        fbuf[o++] = *p;
      }
    }
    fbuf[o] = '\0';
    f = fbuf;
  }
  int r = vsnprintf(buf, n, f, ap);
  if (r < 0) {
    buf[0] = '\0';
    return 0;
  }
  return (size_t)r < n ? (size_t)r : n - 1;
}

/* KARIDNS_NOSYSLOG=1: set once at start-up, before any thread or fork (the children inherit it).  The integration tests export it
 * (tests/lib_proc.sh) so that the servers they start do not fill the build host's system log; they read the messages on the server's
 * stderr, which is the same with and without it. */
static bool g_klog_nosyslog;
static char g_klog_ident[32];

bool klog_nosyslog_from_env(const char *ident) {
  const char *e = getenv("KARIDNS_NOSYSLOG");
  snprintf(g_klog_ident, sizeof(g_klog_ident), "%s", ident ? ident : "");
  g_klog_nosyslog = e && strcmp(e, "1") == 0;
  return g_klog_nosyslog;
}

void klog_syslog_text(int prio, const char *msg) {
  if (!g_klog_nosyslog) {
    syslog(prio, "%s", msg);
    return;
  }
  char line[KLOG_MSG_MAX + 256];
  int r = snprintf(line, sizeof(line) - 1, "%s %ld - - %s", g_klog_ident, (long)getpid(), msg);
  size_t len = r < 0 ? 0 : (size_t)r < sizeof(line) - 1 ? (size_t)r : sizeof(line) - 2;
  line[len++] = '\n';
  ssize_t w = write(STDERR_FILENO, line, len);
  (void)w;
}

/* ---- the messages of the configuration are kept until it has been read (dns_log.h klog_hold_begin()) ---- */
typedef struct klog_held {
  struct klog_held *next;
  int cat, prio;
  char text[];
} klog_held_t;
static _Thread_local struct {
  bool on;
  int (*category)(const char *fmt);
  klog_held_t *head, *tail;
  unsigned kept[2], lost[2];            /* [0] above debug, [1] debug */
} t_hold;

void klog_hold_begin(int (*category)(const char *fmt)) {
  t_hold.on = true;
  t_hold.category = category;
}

bool klog_debug_has_reader(void) {
  return t_hold.on || atomic_load_explicit(&g_klog_hook, memory_order_acquire) != NULL;
}

/* true: the line is kept (or counted as lost); false: write it now */
static bool klog_hold_add(int cat, int prio, const char *fmt, va_list ap, int saved_errno) {
  const int debug = (prio & LOG_PRIMASK) == LOG_DEBUG;
  char msg[KLOG_MSG_MAX];
  klog_held_t *h = NULL;
  size_t len = 0;
  if (t_hold.kept[debug] < KLOG_HOLD_MAX) {
    len = klog_vformat(msg, sizeof(msg), fmt, ap, saved_errno);
    h = malloc(sizeof(*h) + len + 1);
  }
  if (!h) {
    if ((prio & LOG_PRIMASK) <= LOG_ERR) return false;
    t_hold.lost[debug]++;
    return true;
  }
  h->next = NULL;
  h->cat = cat == LOGC_AUTO && t_hold.category ? t_hold.category(fmt) : cat;
  h->prio = prio;
  memcpy(h->text, msg, len + 1);
  if (t_hold.tail) t_hold.tail->next = h;
  else t_hold.head = h;
  t_hold.tail = h;
  t_hold.kept[debug]++;
  return true;
}

void klog_hold_end(bool write_them) {
  klog_held_t *h = t_hold.head;
  const unsigned lost = t_hold.lost[0], lost_debug = t_hold.lost[1];
  const bool routed = atomic_load_explicit(&g_klog_hook, memory_order_acquire) != NULL;
  memset(&t_hold, 0, sizeof(t_hold));
  while (h) {
    klog_held_t *next = h->next;
    if (write_them && (routed || (h->prio & LOG_PRIMASK) != LOG_DEBUG)) kdns_logc(h->cat, h->prio, "%s", h->text);
    free(h);
    h = next;
  }
  if (!write_them) return;
  if (lost) kdns_logc(LOGC_CONFIG, LOG_WARNING, "[Config] %u more message(s) about the configuration could not be kept and are not shown", lost);
  if (lost_debug && routed) kdns_logc(LOGC_CONFIG, LOG_DEBUG, "[Config] %u more debug message(s) about the configuration could not be kept and are not shown", lost_debug);
}

void klog_hold_exit(void) {
  if (t_hold.on) klog_hold_end(true);
}

static void klog_dispatch(int cat, int prio, const char *fmt, va_list ap, int saved_errno) {
  if (t_hold.on) {
    va_list hap;
    va_copy(hap, ap);
    const bool held = klog_hold_add(cat, prio, fmt, hap, saved_errno);
    va_end(hap);
    if (held) return;
  }
  klog_hook_t hook = atomic_load_explicit(&g_klog_hook, memory_order_acquire);
  if (hook) {
    hook(cat, prio, fmt, ap, saved_errno);
    return;
  }
  char msg[KLOG_MSG_MAX];
  klog_vformat(msg, sizeof(msg), fmt, ap, saved_errno);
  klog_syslog_text(prio, msg);
}

void kdns_syslog(int prio, const char *fmt, ...) {
  int saved = errno;
  va_list ap;
  va_start(ap, fmt);
  klog_dispatch(LOGC_AUTO, prio, fmt, ap, saved);
  va_end(ap);
}

void kdns_logc(int cat, int prio, const char *fmt, ...) {
  int saved = errno;
  va_list ap;
  va_start(ap, fmt);
  klog_dispatch(cat, prio, fmt, ap, saved);
  va_end(ap);
}

/* ---- event messages (dns_log.h): the mask, the rate limit, the thread's sink ---- */

_Atomic uint32_t g_logev_mask[LOGC_COUNT];
_Atomic int g_klog_debug_level;   /* (dns_log.h; set by dns_log.c klog_set_debug_level()) */
static _Atomic(klog_level_hook_t) g_klog_level_hook;
static _Thread_local struct { logev_sink_t fn; void *ctx; } t_logev_sink;

void logev_set_mask(int cat, uint32_t mask) {
  if (cat >= 0 && cat < LOGC_COUNT) atomic_store_explicit(&g_logev_mask[cat], mask, memory_order_relaxed);
}

void klog_set_level_hook(klog_level_hook_t hook) {
  atomic_store_explicit(&g_klog_level_hook, hook, memory_order_release);
}

void logev_set_thread_sink(logev_sink_t fn, void *ctx) {
  t_logev_sink.fn = fn;
  t_logev_sink.ctx = ctx;
}

bool logev_thread_has_sink(void) { return t_logev_sink.fn != NULL; }

bool logev_thread_sink_post(int cat, int level, const char *msg) {
  if (!t_logev_sink.fn) return false;
  t_logev_sink.fn(t_logev_sink.ctx, cat, level, NULL, 0, msg);
  return true;
}

void logev_name_text(const char *name, char *out, size_t n) {
  if (!out || n == 0) return;
  size_t o = 0;
  size_t len = name ? strlen(name) : 0;
  if (len > 1) len = dns_name_len_no_root(name, len);   /* (a final "\." is an escaped dot of the last label; "a\\." ends in the root) */
  for (size_t i = 0; i < len; i++) {
    unsigned char c = (unsigned char)name[i];
    if (c >= 0x21 && c <= 0x7e && c != '"' && c != ';') {
      if (o + 1 >= n) break;
      out[o++] = (char)c;
    } else {
      if (o + 4 >= n) break;
      out[o++] = '\\';
      out[o++] = (char)('0' + c / 100);
      out[o++] = (char)('0' + c / 10 % 10);
      out[o++] = (char)('0' + c % 10);
    }
  }
  out[o] = '\0';
}

size_t logev_format_line(char *out, size_t n, const char *client_ip, int client_port, const char *msg) {
  if (!out || n == 0) return 0;
  int r;
  if (client_ip && *client_ip && client_port > 0) r = snprintf(out, n, "client %s#%d: %s", client_ip, client_port, msg);
  else if (client_ip && *client_ip) r = snprintf(out, n, "client %s: %s", client_ip, msg);
  else r = snprintf(out, n, "%s", msg);
  if (r < 0) {
    out[0] = '\0';
    return 0;
  }
  return (size_t)r < n ? (size_t)r : n - 1;
}

/* Messages per second and category.  Every message of these categories is something a client can cause (an UPDATE or transfer that is refused,
 * a query that fails) or a per-transfer line, so none may be able to fill a disk: the limit is not BIND's (BIND logs every one) but it is high
 * enough for an operator to see what is going on, and the count of the others is reported. */
static const uint32_t k_logev_limit_default = 20;
uint32_t logev_rate_limit(int cat) {
  /* 0.7 M3 (D-5): while the debug level in force is above 0 every category may write LOGEV_DEBUG_RATE lines a second (dns_log.h says why that
   * number); at level 0 the limits below are back.  The messages over it are still counted and reported.  The limit is that of each of the two
   * budgets of the category (g_logev_rl below: the lines at info and up, the debug lines). */
  if (klog_debug_level() > 0) return LOGEV_DEBUG_RATE;
  switch (cat) {
    case LOGC_UPDATE_SECURITY: return 10;
    case LOGC_UPDATE: return 20;
    case LOGC_QUERY_ERRORS: return 20;
    case LOGC_XFER_OUT: return 50;
    default: return k_logev_limit_default;
  }
}

/* Two budgets per category (0.7 M3): [0] the lines at critical .. info, [1] the debug lines (level > 0).  Each has the limit above, its own count
 * and its own count of the dropped, so a debug line never takes the place of a line at info and up: a `severity debug n` channel receives the
 * debug lines at debug level 0 as well, and before the split the debug lines M3 added to xfer-out (one or two per request) used up the 50 a
 * second of its notices and errors.  A category whose lines are all at one kind of level (query-errors without the query log: debug only) is
 * limited exactly as before; one with both may write the limit of each.  A suppressed report is made at the level of the last line its budget
 * dropped, so it is itself a line of that budget's kind. */
static log_rate_t g_logev_rl[LOGC_COUNT][2];

void logev_rate_reset(void) {
  for (int i = 0; i < LOGC_COUNT; i++)
    for (int b = 0; b < 2; b++) {
      atomic_store(&g_logev_rl[i][b].sec, 0);
      atomic_store(&g_logev_rl[i][b].count, 0);
      atomic_store(&g_logev_rl[i][b].suppressed, 0);
      atomic_store(&g_logev_rl[i][b].level, b ? 1 : LOG_LVL_INFO);
    }
}

bool log_rate_admit(log_rate_t *r, int level, int64_t now, uint32_t limit, uint32_t *report, int *report_level) {
  *report = 0;
  int64_t s = atomic_load_explicit(&r->sec, memory_order_relaxed);
  /* the first message of a new second.  One second back is not a new one (re-audit Info: a thread that read the clock just before another opened the
   * next second would roll the window back and reset the count, and the next thread forward again, letting through a limit each time); a clock
   * stepped further back starts a window at once, so that the lines do not stop until it catches up */
  if (s != now && (now > s || now < s - 1) && atomic_compare_exchange_strong(&r->sec, &s, now)) {
    atomic_store_explicit(&r->count, 0, memory_order_relaxed);
    *report = atomic_exchange_explicit(&r->suppressed, 0, memory_order_relaxed);
    *report_level = atomic_load_explicit(&r->level, memory_order_relaxed);
  }
  /* (the load first: a flood past the limit does not keep incrementing the count) */
  if (atomic_load_explicit(&r->count, memory_order_relaxed) >= limit || atomic_fetch_add_explicit(&r->count, 1, memory_order_relaxed) >= limit) {
    atomic_fetch_add_explicit(&r->suppressed, 1, memory_order_relaxed);
    atomic_store_explicit(&r->level, level, memory_order_relaxed);
    return false;
  }
  return true;
}

bool logev_admit_at(int cat, int level, int64_t now, uint32_t *report, int *report_level) {
  *report = 0;
  if (cat < 0 || cat >= LOGC_COUNT) return false;
  return log_rate_admit(&g_logev_rl[cat][level > 0], level, now, logev_rate_limit(cat), report, report_level);
}

/* hand a finished record to the thread's sink, or format and route it here */
static void logev_dispatch(int cat, int level, const char *client_ip, int client_port, const char *msg) {
  if (t_logev_sink.fn) {
    t_logev_sink.fn(t_logev_sink.ctx, cat, level, client_ip, client_port, msg);
    return;
  }
  klog_level_hook_t hook = atomic_load_explicit(&g_klog_level_hook, memory_order_acquire);
  if (!hook) return;
  char line[KLOG_MSG_MAX];
  logev_format_line(line, sizeof(line), client_ip, client_port, msg);
  hook(cat, level, line);
}

static void logev_report(int cat, int level, uint32_t n) {
  char msg[LOGEV_MSG_MAX];
  snprintf(msg, sizeof(msg), "%u message(s) suppressed by the rate limit of %u per second", (unsigned)n, (unsigned)logev_rate_limit(cat));
  logev_dispatch(cat, level, NULL, 0, msg);
}

void logev_flush_suppressed(int64_t now) {
  /* every category (0.7 M3: the debug messages of all of them go through the rate limit; before, only these four had event messages:
   * update-security, update, query-errors, xfer-out) */
  for (int c = 0; c < LOGC_COUNT; c++)
    for (int b = 0; b < 2; b++) {                   /* both budgets (the lines at info and up, the debug lines), each reported for itself */
      if (atomic_load_explicit(&g_logev_rl[c][b].suppressed, memory_order_relaxed) == 0) continue;
      if (atomic_load_explicit(&g_logev_rl[c][b].sec, memory_order_relaxed) == now) continue;     /* its second is not over */
      uint32_t n = atomic_exchange_explicit(&g_logev_rl[c][b].suppressed, 0, memory_order_relaxed);
      int lv = atomic_load_explicit(&g_logev_rl[c][b].level, memory_order_relaxed);
      if (n && logev_wanted(c, lv)) logev_report(c, lv, n);
    }
}

void logev_vpost(int cat, int level, const char *client_ip, int client_port, const char *fmt, va_list ap) {
  if (!logev_wanted(cat, level)) return;
  uint32_t rep;
  int rep_level = level;
  if (!logev_admit_at(cat, level, (int64_t)time(NULL), &rep, &rep_level)) return;
  if (rep && logev_wanted(cat, rep_level)) logev_report(cat, rep_level, rep);
  char msg[LOGEV_MSG_MAX];
  vsnprintf(msg, sizeof(msg), fmt, ap);
  logev_dispatch(cat, level, client_ip, client_port, msg);
}

void logev_post(int cat, int level, const char *client_ip, int client_port, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  logev_vpost(cat, level, client_ip, client_port, fmt, ap);
  va_end(ap);
}
#endif
