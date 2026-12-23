#ifndef DNS_CHILD_LOG_H
#define DNS_CHILD_LOG_H

/*
 * dns_child_log.h - the messages of a helper process of the manager (karidns-dbloader, dns_db_supervisor.c; the children of dns_child_sup.c).
 *
 * The helper's stderr is a pipe made for every start.  It writes "<N>[TAG] text" lines, N = the syslog priority; "<7:L>[TAG] text" is a message at
 * debug level L, 1..99 (logged at debug 10 at most, the highest level of the server's messages).  The manager reads the pipe without blocking,
 * line by line, and logs every line in the category of the helper, so that `logging { category ... }` decides where it goes.  The bytes are
 * untrusted: child_logrd_t cuts a line at CHILD_LOG_TEXT_MAX, escapes everything but printable ASCII, accepts any end of line / end of stream,
 * and forwards at most CHILD_LOG_RATE_LINES lines per second of warning and worse, and as many of the other lines (two budgets: a flood of info
 * lines does not drop an error; the rest are counted and reported once).  A read takes at most CHILD_LOG_READ_BUDGET bytes, so a helper that
 * floods the pipe cannot keep the manager from its signals; the helper blocks on a full pipe meanwhile.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CHILD_LOG_TEXT_MAX 512        /* the longest text of a line (after the "<N>" priority), escaped; a longer line ends in "..." */
#define CHILD_LOG_RATE_LINES 50       /* lines forwarded per second: of warning and worse, and of the others (each) */
#define CHILD_LOG_READ_BUDGET 65536   /* bytes taken from the pipe by one child_log_read() */

/* Whose messages they are.  A constant of the supervisor of that helper */
typedef struct {
  const char *tag;          /* "[DB]": a line that does not start with it gets it (the helper cannot pass for another part of the server) */
  const char *who;          /* "the loader": in the report of the lines that were dropped */
  int cat;                  /* LOGC_*: the category of its lines */
  int worst;                /* the highest syslog priority a line of it may have (LOG_ERR): a worse one is logged with this one */
} child_log_src_t;

/* prio: the syslog priority; level: 0, or the debug level of a "<7:L>" line (0.7 M2) */
typedef void (*child_logrd_sink_t)(int prio, int level, const char *text, void *ud);
typedef struct {
  char buf[CHILD_LOG_TEXT_MAX + 1];
  size_t len;
  bool over;                /* the line is longer than CHILD_LOG_TEXT_MAX: the rest of it is dropped */
  bool pending_cr;          /* the last byte was a CR: dropped when a LF follows, else it is part of the text */
  int64_t window_ms;        /* start of the second being counted */
  unsigned window_lines;    /* lines of that second below warning (debug lines among them) */
  unsigned window_urgent;   /* ... of warning and worse */
  unsigned long suppressed; /* lines dropped by the rate limit since the last report */
  const child_log_src_t *src;
} child_logrd_t;

void child_logrd_init(child_logrd_t *rd, const child_log_src_t *src);
/* Take n bytes read from the helper; every complete line goes to sink(prio, text, ud).  now_ms: any monotonic clock (the rate limit). */
void child_logrd_feed(child_logrd_t *rd, const char *data, size_t n, int64_t now_ms, child_logrd_sink_t sink, void *ud);
/* Time passes without bytes: the report of the lines the rate limit dropped is made once their second is over. */
void child_logrd_tick(child_logrd_t *rd, int64_t now_ms, child_logrd_sink_t sink, void *ud);
/* The end of the stream: a line without its newline is forwarded, and a pending report of suppressed lines is made. */
void child_logrd_flush(child_logrd_t *rd, int64_t now_ms, child_logrd_sink_t sink, void *ud);
/* The "<N>" or "<7:L>" in front of a line (see the top): its length, 0 = none (then *prio LOG_NOTICE, *level 0).  text is NUL-terminated. */
size_t child_logrd_prefix(const char *text, int *prio, int *level);
/* The sink of the manager; ud: the child_log_src_t.  kdns_logc() in its category (a debug line: logev_post() at its level), with the tag in front of a text that lacks it */
void child_log_sink(int prio, int level, const char *text, void *ud);

/* Reads what the helper has written to fd (non-blocking; at most CHILD_LOG_READ_BUDGET bytes) and logs the lines with child_log_sink().
 * CHILD_LOG_MORE: the budget ran out, more may be waiting (call again after the signals have been looked at); CHILD_LOG_EMPTY: nothing more for now.
 * CHILD_LOG_END: the end of the stream, everything is logged; CHILD_LOG_FAILED: the read failed (errno).  After these two the caller closes fd. */
typedef enum { CHILD_LOG_EMPTY = 0, CHILD_LOG_MORE, CHILD_LOG_END, CHILD_LOG_FAILED } child_log_read_t;
child_log_read_t child_log_read(int fd, child_logrd_t *rd);

#endif /* DNS_CHILD_LOG_H */
