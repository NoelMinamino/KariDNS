#ifndef TLS_SHARE_H
#define TLS_SHARE_H

/*
 * tls_share.h - options { tls-handshake-share }: how much of a CPU the handshakes of new clients may use, and who is next when they have to wait.  Arithmetic only: the caller brings the time and
 * what a step has cost.
 *
 * Anybody can ask for handshakes, and karidns-tls would do them with a whole CPU, which UDP and TCP miss on a server that has none to spare (nice does not help).  A share of time holds for every
 * kind of key and every host; a number per second would not.  Time that is not used is saved up to TLS_SHARE_BURST_US, so that a few hundred clients at once do not wait.  A step can cost more than is
 * left: the debt is paid by waiting.
 */

#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>

#define TLS_SHARE_BURST_US 100000          /* 100 ms of CPU: some 200 handshakes with an EC key */
#define TLS_SHARE_SAY_MS 60000             /* a line at most this often, ... */
#define TLS_SHARE_LONG_MS 1000             /* ... and only when they have had to wait for this long, again and again */

typedef struct {
  uint32_t percent;                        /* of one CPU; 0: no limit */
  int64_t credit_us;                       /* what they may use now; 0 or less: they wait */
  int64_t at_ms;                           /* the time that is counted in it */
  int64_t since_ms, said_ms;               /* since when they have had to wait again and again, and the last line about it; -1: not */
} tls_share_t;

/* percent: 1 to 99, anything else is no limit.  The first time with all that can be saved up */
void tls_share_init(tls_share_t *s);
void tls_share_set(tls_share_t *s, uint32_t percent, int64_t now_ms);
/* The time until now is counted.  true: a step may be done */
bool tls_share_count(tls_share_t *s, int64_t now_ms);
static inline bool tls_share_may(const tls_share_t *s) { return s->percent == 0 || s->credit_us > 0; }
void tls_share_spend(tls_share_t *s, int64_t us);
/* Milliseconds until a step may be done (0: now) */
int64_t tls_share_wait_ms(const tls_share_t *s);
/* Somebody has to wait.  true: a line is due */
bool tls_share_say(tls_share_t *s, int64_t now_ms);

/* What the clients of a source have cost lately (halved every second): when handshakes have to wait, those of a source that asks for little come before a flood from one address.  An IPv4 address, or an
 * IPv6 /64, has a place by a hash with a secret of this process; two that share one share its number */
#define TLS_SOURCES 1024u
#define TLS_SOURCE_STEP_US 4096u           /* less than this makes no difference: a few handshakes */
typedef struct {
  uint64_t secret;
  int64_t at_ms;
  uint32_t used_us[TLS_SOURCES];
} tls_sources_t;

uint32_t tls_source_of(const tls_sources_t *t, const struct sockaddr_storage *a);
void tls_source_spend(tls_sources_t *t, uint32_t source, int64_t us);
void tls_sources_count(tls_sources_t *t, int64_t now_ms);
/* The lowest goes first.  begun: our part of the handshake has been paid for, with own_us: it is ended before another one is begun, or a flood from many addresses would let none end.  What it has cost itself
 * does not count against it: one step can cost more than TLS_SOURCE_STEP_US (an RSA key of 4096 bits, a slow CPU) */
uint32_t tls_source_rank(const tls_sources_t *t, uint32_t source, uint32_t own_us, bool begun);

#endif /* TLS_SHARE_H */
