/* dns_child_log.c - see dns_child_log.h */
#include "dns_child_log.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>
#include "dns_log.h"
#include "dns_utils.h"

void child_logrd_init(child_logrd_t *rd, const child_log_src_t *src) {
  memset(rd, 0, sizeof(*rd));
  rd->src = src;
}

/* the report of the lines the rate limit dropped */
static void logrd_report(child_logrd_t *rd, child_logrd_sink_t sink, void *ud) {
  char msg[160];
  snprintf(msg, sizeof(msg), "%s %lu line(s) of %s's output were not logged (more than %d per second)", rd->src->tag, rd->suppressed, rd->src->who, CHILD_LOG_RATE_LINES);
  sink(LOG_WARNING, 0, msg, ud);
  rd->suppressed = 0;
}

/* The priority of a line: "<N>" (N = 0..7, the syslog priority), or (0.7 M2) "<7:L>" (L = 1..99 without a leading 0: a message at debug level
 * L).  Returns the length of the prefix, 0 when the line has none (then LOG_NOTICE, level 0; the text is the whole line). */
size_t child_logrd_prefix(const char *text, int *prio, int *level) {
  *prio = LOG_NOTICE;
  *level = 0;
  if (text[0] != '<' || text[1] < '0' || text[1] > '7') return 0;
  if (text[2] == '>') {
    *prio = text[1] - '0';
    return 3;
  }
  if (text[1] != '7' || text[2] != ':' || text[3] < '1' || text[3] > '9') return 0;
  int l = text[3] - '0';
  size_t i = 4;
  if (text[i] >= '0' && text[i] <= '9') l = l * 10 + (text[i++] - '0');
  if (text[i] != '>') return 0;
  *prio = LOG_DEBUG;
  *level = l;
  return i + 1;
}

/* One complete line: a priority (child_logrd_prefix()) and the text, subject to the rate limit.  0.7: the warnings and errors have a budget of
 * their own, so that the info and debug lines of a busy second (the shared zone code says one line per presigned zone) cannot drop them */
static void logrd_line(child_logrd_t *rd, int64_t now_ms, child_logrd_sink_t sink, void *ud) {
  if (rd->over) {
    memcpy(rd->buf + rd->len, "...", 3);
    rd->len += 3;
  }
  rd->buf[rd->len] = '\0';
  int prio, level;
  const char *text = rd->buf;
  text += child_logrd_prefix(text, &prio, &level);
  while (*text == ' ') text++;
  if (*text) {
    if (now_ms - rd->window_ms >= 1000 || now_ms < rd->window_ms) {     /* a new second (or the clock went back): report what the last one dropped */
      if (rd->suppressed) logrd_report(rd, sink, ud);
      rd->window_ms = now_ms;
      rd->window_lines = 0;
      rd->window_urgent = 0;
    }
    unsigned *count = level == 0 && prio <= LOG_WARNING ? &rd->window_urgent : &rd->window_lines;
    if (*count < CHILD_LOG_RATE_LINES) {
      (*count)++;
      sink(prio, level, text, ud);
    } else {
      rd->suppressed++;
    }
  }
  rd->len = 0;
  rd->over = false;
  rd->pending_cr = false;
}

/* text of the line: printable ASCII as it is, a tab as a space, everything else \xNN (a helper writes what others sent it, names out of a
 * database for example; nothing it writes may start a line of the log or hide in it) */
static void logrd_put(child_logrd_t *rd, unsigned char c) {
  char esc[4];
  const char *p = esc;
  size_t n = 1;
  if (c >= 0x20 && c < 0x7f) esc[0] = (char)c;
  else if (c == '\t') esc[0] = ' ';
  else {
    static const char hex[] = "0123456789abcdef";
    esc[0] = '\\';
    esc[1] = 'x';
    esc[2] = hex[c >> 4];
    esc[3] = hex[c & 15];
    n = 4;
  }
  if (rd->over) return;
  if (rd->len + n > CHILD_LOG_TEXT_MAX - 3) {      /* room for the "..." that marks a cut line */
    rd->over = true;
    return;
  }
  memcpy(rd->buf + rd->len, p, n);
  rd->len += n;
}

void child_logrd_feed(child_logrd_t *rd, const char *data, size_t n, int64_t now_ms, child_logrd_sink_t sink, void *ud) {
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)data[i];
    if (rd->pending_cr) {
      rd->pending_cr = false;
      if (c != '\n') logrd_put(rd, '\r');       /* (a CR that does not end a CRLF is text) */
    }
    if (c == '\n') logrd_line(rd, now_ms, sink, ud);
    else if (c == '\r') rd->pending_cr = true;
    else logrd_put(rd, c);
  }
}

void child_logrd_flush(child_logrd_t *rd, int64_t now_ms, child_logrd_sink_t sink, void *ud) {
  if (rd->pending_cr) logrd_put(rd, '\r');
  if (rd->len > 0 || rd->over) logrd_line(rd, now_ms, sink, ud);
  rd->pending_cr = false;
  if (rd->suppressed) logrd_report(rd, sink, ud);        /* nothing follows: say it now */
}

void child_logrd_tick(child_logrd_t *rd, int64_t now_ms, child_logrd_sink_t sink, void *ud) {
  if (rd->suppressed && (now_ms - rd->window_ms >= 1000 || now_ms < rd->window_ms)) logrd_report(rd, sink, ud);
}

void child_log_sink(int prio, int level, const char *text, void *ud) {
  const child_log_src_t *const src = ud;
  /* review 2026-11-23 D-L2: a helper is not trusted to say who it is or how loud it is.  Every line of an honest one starts with its tag; any other text, "[Sandbox] ..."
   * or "[Startup] ..." of one that pretends to be the server, is logged after its tag.  And no line is above `worst`: an emergency, alert or critical line would reach
   * every terminal or page someone (syslog.conf *.emerg) on the word of a process that reads a database or talks to everybody. */
  if (prio < src->worst) prio = src->worst;
  const size_t n = strlen(src->tag);
  const bool tagged = strncmp(text, src->tag, n) == 0 && text[n] == ' ';
  const char *const tag = tagged ? "" : src->tag, *const sp = tagged ? "" : " ";
  /* a debug line goes at its own level (the manager's channels and level decide, dns_log.h logev_post(): one atomic load when nobody wants it);
   * above debug 10, the highest level a message of the server has (LOGEV_LEVEL_MAX), at debug 10, so that a `severity debug 99` channel or
   * `karictl trace 99` still shows it (the loader writes none above 10) */
  if (level > 0) logev_post(src->cat, level > LOGEV_LEVEL_MAX ? LOGEV_LEVEL_MAX : level, NULL, 0, "%s%s%s", tag, sp, text);
  else kdns_logc(src->cat, prio, "%s%s%s", tag, sp, text);
}

child_log_read_t child_log_read(int fd, child_logrd_t *rd) {
  void *const src = (void *)(uintptr_t)rd->src;
  char buf[4096];
  child_logrd_tick(rd, dns_mono_ms(), child_log_sink, src);        /* (a flood that stopped is reported when its second is over, not with the next line) */
  for (size_t total = 0; total < CHILD_LOG_READ_BUDGET;) {
    const ssize_t r = read(fd, buf, sizeof(buf));
    if (r > 0) {
      total += (size_t)r;
      child_logrd_feed(rd, buf, (size_t)r, dns_mono_ms(), child_log_sink, src);
    } else if (r < 0 && errno == EINTR) {
      continue;
    } else if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      return CHILD_LOG_EMPTY;
    } else {                                    /* the end of the stream (the helper, and everything it started, closed its stderr), or an error */
      const int e = errno;
      child_logrd_flush(rd, dns_mono_ms(), child_log_sink, src);
      errno = e;
      return r == 0 ? CHILD_LOG_END : CHILD_LOG_FAILED;
    }
  }
  return CHILD_LOG_MORE;
}
