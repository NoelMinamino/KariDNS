/* tls_share.c - see tls_share.h */
#include "tls_share.h"

#include <netinet/in.h>
#include <string.h>

void tls_share_init(tls_share_t *s) { *s = (tls_share_t){ .credit_us = TLS_SHARE_BURST_US, .since_ms = -1, .said_ms = -1 }; }

void tls_share_set(tls_share_t *s, uint32_t percent, int64_t now_ms) {
  if (s->percent) (void)tls_share_count(s, now_ms);
  else s->credit_us = TLS_SHARE_BURST_US;
  s->at_ms = now_ms;
  s->percent = percent < 100 ? percent : 0;
}

bool tls_share_count(tls_share_t *s, int64_t now_ms) {
  if (s->percent == 0) return true;
  const int64_t ms = now_ms - s->at_ms;
  if (ms > 0) {
    s->at_ms = now_ms;
    /* (1 % of a millisecond is 10 us; a long time is cut, so that nothing overflows) */
    s->credit_us += (ms < 100000000 ? ms : 100000000) * 10 * (int64_t)s->percent;
    if (s->credit_us > TLS_SHARE_BURST_US) s->credit_us = TLS_SHARE_BURST_US;
  }
  if (s->credit_us >= TLS_SHARE_BURST_US / 2) s->since_ms = -1;      /* (they ask for less than they may have: it is over) */
  return tls_share_may(s);
}

void tls_share_spend(tls_share_t *s, int64_t us) {
  if (s->percent) s->credit_us -= us;
}

int64_t tls_share_wait_ms(const tls_share_t *s) { return tls_share_may(s) ? 0 : -s->credit_us / (10 * (int64_t)s->percent) + 1; }

bool tls_share_say(tls_share_t *s, int64_t now_ms) {
  if (s->since_ms < 0) s->since_ms = now_ms;
  if (now_ms - s->since_ms < TLS_SHARE_LONG_MS || (s->said_ms >= 0 && now_ms - s->said_ms < TLS_SHARE_SAY_MS)) return false;
  s->said_ms = now_ms;
  return true;
}

uint32_t tls_source_of(const tls_sources_t *t, const struct sockaddr_storage *a) {
  uint64_t x = 0;
  if (a->ss_family == AF_INET6) memcpy(&x, &((const struct sockaddr_in6 *)(const void *)a)->sin6_addr, 8);
  else memcpy(&x, &((const struct sockaddr_in *)(const void *)a)->sin_addr, 4);
  x ^= t->secret;                          /* (splitmix64) */
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9u;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebu;
  return (uint32_t)((x ^ (x >> 31)) % TLS_SOURCES);
}

void tls_source_spend(tls_sources_t *t, uint32_t source, int64_t us) {
  uint32_t *const u = &t->used_us[source % TLS_SOURCES];
  if (us > 0) *u = us < (int64_t)(UINT32_MAX / 2 - *u) ? *u + (uint32_t)us : UINT32_MAX / 2;
}

void tls_sources_count(tls_sources_t *t, int64_t now_ms) {
  const int64_t s = (now_ms - t->at_ms) / 1000;
  if (s <= 0) return;
  t->at_ms += s * 1000;
  for (uint32_t i = 0; i < TLS_SOURCES; i++) t->used_us[i] = s < 32 ? t->used_us[i] >> s : 0;
}

uint32_t tls_source_rank(const tls_sources_t *t, uint32_t source, uint32_t own_us, bool begun) {
  const uint32_t used = t->used_us[source % TLS_SOURCES];
  return (used > own_us ? used - own_us : 0) / TLS_SOURCE_STEP_US * 2 + !begun;
}
