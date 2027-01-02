#define OPENSSL_SUPPRESS_DEPRECATED 1
#include "dns_axfr_ixfr.h"
#include "ctl_age.h"
#include "dns_wire.h"
#include "dns_zone_parser.h"
#include "dns_zone_image.h"
#include "dns_config_parser.h"
#include "dns_utils.h"
#include "dns_long_work.h"
#include "dns_catalog_zone.h"
#include "dns_dnstap.h"
#include "dns_edns_ecs.h"
#include "dns_edns_resp.h"
#include "dns_priv_sandbox.h"
#include "dns_notify.h"
#include "dns_tsig_acl.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include "dns_thread_name.h"
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <openssl/crypto.h>
#include "dns_log.h"
#include <time.h>
#include <unistd.h>

/* ---- batch 4: the policy of the secondary side (transfers-in / transfers-out / transfers-per-ns, the rate limiter, the order of the
 * primaries, the time limits).  Plain functions of numbers: no socket is touched here. ---- */

_Atomic int g_xfr_in_active = 0;
_Atomic int g_xfr_out_active = 0;
_Atomic uint64_t g_xfr_out_total[2][XFR_OUT_RESULTS];
#ifdef KARIDNS_TEST_EVICT
/* TEST ONLY (as xfr-delay): `karictl xfr-fail thread|memory|off` makes xfr_out_start() behave as if pthread_create() (XD_NO_THREAD) or the allocation of the transfer's arguments (XD_NO_MEMORY) had
 * failed, so that the refusal of those branches can be tested (run_xfr_dispatch_fault_test.sh).  Here, as many test programs link this file without the server */
_Atomic int g_test_xfr_fail;
#endif
/* max-transfer-time-out / max-transfer-idle-out of the outbound transfer this thread serves (send_tcp_dns_message() reads them) */
_Thread_local int64_t g_tcp_send_deadline_ms = 0;   /* CLOCK_MONOTONIC ms */
_Thread_local uint32_t g_tcp_send_idle_secs = 0;

bool xfr_counter_acquire(_Atomic int *c, uint32_t limit) {
  int cur = atomic_load_explicit(c, memory_order_relaxed);
  do {
    if (cur < 0 || (uint32_t)cur >= limit) return false;
  } while (!atomic_compare_exchange_weak_explicit(c, &cur, cur + 1, memory_order_acq_rel, memory_order_relaxed));
  return true;
}

void xfr_counter_release(_Atomic int *c) { atomic_fetch_sub_explicit(c, 1, memory_order_acq_rel); }

/* Gives back the slot the scheduler took before it started a thread, but never takes the count below 0: a thread started without a slot
 * (a unit test) leaves it alone.  A compare-and-swap, so a concurrent acquire is not overwritten (a store of 0 after a fetch_sub could). */
static void xfr_slot_give_back(_Atomic int *c) {
  int cur = atomic_load_explicit(c, memory_order_acquire);
  while (cur > 0 && !atomic_compare_exchange_weak_explicit(c, &cur, cur - 1, memory_order_acq_rel, memory_order_acquire)) {
  }
}

/* One slot per remote address that a transfer has been started from (the table never frees a slot: at most XFR_NS_SLOTS different
 * primaries; beyond that the limit is not enforced for a new address, which is logged once).  The address is folded into 64 bits; two
 * addresses that fold to the same number share a quota, which can only make the limit stricter. */
#define XFR_NS_SLOTS 256
static struct {
  _Atomic uint64_t key;   /* 0 = free */
  _Atomic int n;
} g_ns_slots[XFR_NS_SLOTS];

static uint64_t xfr_ns_key(const struct sockaddr_storage *a) {
  uint64_t h = 1469598103934665603ULL ^ a->ss_family; /* FNV-1a over the address octets (the port does not matter: "a given remote name server") */
  const uint8_t *p = NULL;
  size_t n = 0;
  if (a->ss_family == AF_INET) {
    p = (const uint8_t *)&((const struct sockaddr_in *)a)->sin_addr;
    n = 4;
  } else if (a->ss_family == AF_INET6) {
    p = (const uint8_t *)&((const struct sockaddr_in6 *)a)->sin6_addr;
    n = 16;
  }
  for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 1099511628211ULL;
  return h ? h : 1;
}

static _Atomic int *xfr_ns_slot(uint64_t key, bool create) {
  for (size_t i = 0; i < XFR_NS_SLOTS; i++) {
    size_t idx = (size_t)((key + i) % XFR_NS_SLOTS);
    uint64_t cur = atomic_load_explicit(&g_ns_slots[idx].key, memory_order_acquire);
    if (cur == key) return &g_ns_slots[idx].n;
    if (cur == 0 && create) {
      uint64_t expect = 0;
      if (atomic_compare_exchange_strong_explicit(&g_ns_slots[idx].key, &expect, key, memory_order_acq_rel, memory_order_acquire) || expect == key)
        return &g_ns_slots[idx].n;
      i--; /* somebody else took the slot: look at it again */
    }
  }
  return NULL;
}

bool xfr_ns_acquire(const struct sockaddr_storage *a, uint32_t limit) {
  _Atomic int *n = xfr_ns_slot(xfr_ns_key(a), true);
  if (!n) {
    static _Atomic bool logged = false;
    if (!atomic_exchange(&logged, true))
      syslog(LOG_WARNING, "[XFR] more than %d different primaries: transfers-per-ns is not enforced for the others", XFR_NS_SLOTS);
    return true;
  }
  return xfr_counter_acquire(n, limit);
}

bool xfr_ns_full(const char *ip, uint32_t limit) {
  struct sockaddr_storage a;
  memset(&a, 0, sizeof(a));
  if (inet_pton(AF_INET, ip, &((struct sockaddr_in *)&a)->sin_addr) == 1) a.ss_family = AF_INET;
  else if (inet_pton(AF_INET6, ip, &((struct sockaddr_in6 *)&a)->sin6_addr) == 1) a.ss_family = AF_INET6;
  else return false;
  const _Atomic int *const n = xfr_ns_slot(xfr_ns_key(&a), false);
  const int used = n ? atomic_load_explicit(n, memory_order_relaxed) : 0;
  return used > 0 && (uint32_t)used >= limit;
}

void xfr_ns_release(const struct sockaddr_storage *a) {
  _Atomic int *n = xfr_ns_slot(xfr_ns_key(a), false);
  if (n) xfr_counter_release(n);
}

bool xfr_rl_left(const xfr_rl_t *rl, uint32_t rate, time_t now) { return rl->sec != now || rl->used < (rate ? rate : 1); }
bool xfr_rl_take(xfr_rl_t *rl, uint32_t rate, time_t now) {
  if (rate == 0) rate = 1;
  if (rl->sec != now) {
    rl->sec = now;
    rl->used = 0;
  }
  if (rl->used >= rate) return false;
  rl->used++;
  return true;
}

uint32_t xfr_read_budget(time_t now, time_t deadline, uint32_t idle_secs, bool *expired) {
  if (expired) *expired = false;
  uint32_t b = idle_secs;
  if (deadline) {
    if (now >= deadline) {
      if (expired) *expired = true;
      return 0;
    }
    uint64_t left = (uint64_t)(deadline - now);
    if (b == 0 || left < b) b = left > UINT32_MAX ? UINT32_MAX : (uint32_t)left;
  }
  return b;
}

/* Is the primary's serial behind ours?  RFC 1982 §3.2 leaves the comparison undefined when the distance is exactly 2^31; that case is
 * treated as "behind" here (serial_is_newer() is false for it both ways), so a zone is not replaced by a serial that cannot be ordered. */
bool xfr_serial_behind(uint32_t ours, uint32_t theirs) { return ours != theirs && !serial_is_newer(theirs, ours); }

void xfr_run_primaries(int n, xfr_try_fn fn, void *arg, xfr_run_t *out) {
  memset(out, 0, sizeof(*out));
  out->transferred_idx = -1;
  for (int i = 0; i < n; i++) {
    int r = fn(arg, i);
    if (r != XFR_R_DEFERRED) out->tried++;
    switch (r) {
      case XFR_R_TRANSFERRED: out->transferred_idx = i; break;
      case XFR_R_UPTODATE: out->uptodate++; break;
      case XFR_R_BEHIND: out->behind++; break;
      case XFR_R_DEFERRED:
        out->deferred++;
        out->later |= 1u << i;
        break;
      default: out->failed++; break;
    }
    if (r == XFR_R_TRANSFERRED) break;
  }
}

void free_ixfr_txn(ixfr_txn_t *txn) {
  if (!txn) return;
  if (txn->acct) zone_bytes_resident_add(txn->acct - 1, -(int64_t)txn->bytes);
  long_work_t *const work = long_work_suspend();      /* (mostly with the lock of the history, which the workers take for an IXFR) */
  zone_arena_destroy(&txn->arena);
  long_work_resume(work);
  if (txn->deleted) free(txn->deleted);
  if (txn->added) free(txn->added);
  free(txn);
}

/* ---- IXFR difference (S5 B-2): two images are compared; the old builder no longer exists ----
 * An RR of one version is "in" the other when the other has an RR with the same owner (case-insensitive), type, class,
 * TTL, tinydns time stamp / location, tags and RDATA (RFC 2136 §1.1.1: equal RDATA is the same RR; names compare as
 * RFC 4034 §6.2 canonical form, the way compare_records() did on builder records). */
static bool ixfr_ext_equal(const zone_image_ext_t *a, const zone_image_ext_t *b, const zone_image_t *ia,
                           const zone_image_t *ib) {
  if (!a && !b) return true;
  zone_image_ext_t none;
  memset(&none, 0, sizeof(none));
  if (!a) a = &none;
  if (!b) b = &none;
  if (a->ttd != b->ttd || ((a->flags ^ b->flags) & ZONE_IMAGE_EXT_COUNTDOWN) || a->loc[0] != b->loc[0] ||
      a->loc[1] != b->loc[1])
    return false;
  const char *ea = zone_image_str(ia, a->ecs_tag_off), *eb = zone_image_str(ib, b->ecs_tag_off);
  const char *la = zone_image_str(ia, a->loc_tag_off), *lb = zone_image_str(ib, b->loc_tag_off);
  if ((ea == NULL) != (eb == NULL) || (ea && strcasecmp(ea, eb) != 0)) return false;
  if ((la == NULL) != (lb == NULL) || (la && strcasecmp(la, lb) != 0)) return false;
  return true;
}

static bool ixfr_rdata_equal(const zone_image_t *ia, uint32_t a, const zone_image_t *ib, uint32_t b) {
  uint16_t la = zone_image_rr_rdlen(ia, a), lb = zone_image_rr_rdlen(ib, b);
  if (la != lb) return false;
  if (la == 0) return true;
  const uint8_t *pa = zone_image_rr_rdata(ia, a), *pb = zone_image_rr_rdata(ib, b);
  if (memcmp(pa, pb, la) == 0) return true;
  /* the stored RDATA is uncompressed, so a difference can only be the case of a domain name; only the types with
   * names in their RDATA can be equal in canonical form, and then only if the octets agree when case is folded */
  uint16_t type = zone_image_rr_type(ia, a);
  if (!dns_rdata_name_layout(type) && !(zone_image_rrs(ia)[a].flags & ZONE_IMAGE_RR_RAW)) return false;
  for (uint16_t i = 0; i < la; i++) {
    uint8_t x = pa[i], y = pb[i];
    if (x >= 'A' && x <= 'Z') x |= 0x20;
    if (y >= 'A' && y <= 'Z') y |= 0x20;
    if (x != y) return false;
  }
  /* exact answer through the same comparison the builder records used */
  zone_arena_t scratch;
  zone_arena_init(&scratch);
  dns_record_t ra, rb;
  bool same = zone_image_rr_to_record(ia, a, &scratch, &ra) == 0 && zone_image_rr_to_record(ib, b, &scratch, &rb) == 0 &&
              compare_records(&ra, &rb, true);
  zone_arena_destroy(&scratch);
  return same;
}

static bool ixfr_rr_equal(const zone_image_t *img, uint32_t rr, const zone_image_t *other, uint32_t k) {
  return zone_image_rr_type(other, k) == zone_image_rr_type(img, rr) && zone_image_rr_class(other, k) == zone_image_rr_class(img, rr) &&
         zone_image_rr_ttl(other, k) == zone_image_rr_ttl(img, rr) && ixfr_ext_equal(zone_image_rr_ext(img, rr), zone_image_rr_ext(other, k), img, other) &&
         ixfr_rdata_equal(img, rr, other, k);
}

/* The RRs of one name with many RRs, by a keyed hash of what makes two RRs equal (ixfr_rr_equal(); the RDATA in its canonical form): without it every RR of the name in one version is compared with every one
 * in the other (100,000 A records at one name: a minute). */
typedef struct {
  uint32_t *head, *next, first, mask;
  uint8_t *buf;                                          /* (65535 octets) */
} ixfr_rrtab_t;
static uint64_t ixfr_rr_hash(const zone_image_t *img, uint32_t rr, uint8_t *buf) {
  const uint16_t type = zone_image_rr_type(img, rr), len = zone_image_rr_rdlen(img, rr);
  const zone_image_ext_t *x = zone_image_rr_ext(img, rr);
  uint64_t w[4] = { (uint64_t)type << 48 | (uint64_t)zone_image_rr_class(img, rr) << 32 | zone_image_rr_ttl(img, rr), 0, 0, 0 }, h = 0;
  if (x) {
    const char *e = zone_image_str(img, x->ecs_tag_off), *l = zone_image_str(img, x->loc_tag_off);
    w[1] = (uint64_t)x->ttd;
    w[2] = (uint64_t)(uint8_t)x->loc[0] << 16 | (uint64_t)(uint8_t)x->loc[1] << 8 | ((x->flags & ZONE_IMAGE_EXT_COUNTDOWN) != 0);
    if (e) h = zone_build_hash(e, 1);
    if (l) h = zone_build_hash(l, h ^ 2);
  }
  h = zone_build_hash_data(w, sizeof(w), h);
  if (len) {
    memcpy(buf, zone_image_rr_rdata(img, rr), len);
    dns_canonical_downcase_rdata(type, buf, len);
    h = zone_build_hash_data(buf, len, h);
  }
  return h;
}
static void ixfr_rrtab_free(ixfr_rrtab_t *t) {
  free(t->head);
  free(t->next);
  free(t->buf);
}
static bool ixfr_rrtab_make(ixfr_rrtab_t *t, const zone_image_t *img, uint32_t id) {
  const uint32_t n = zone_image_name_rr_count(img, id);
  size_t size = 64;
  while (size < (size_t)n * 2) size *= 2;
  t->first = zone_image_name_first_rr(img, id);
  t->mask = (uint32_t)(size - 1);
  t->head = malloc(size * sizeof(uint32_t));
  t->next = malloc((size_t)n * sizeof(uint32_t));
  t->buf = malloc(65535);
  if (!t->head || !t->next || !t->buf) {
    ixfr_rrtab_free(t);
    return false;
  }
  for (size_t i = 0; i < size; i++) t->head[i] = ZONE_IMAGE_NONE;
  for (uint32_t i = 0; i < n; i++) {
    long_work_step();
    uint32_t *const h = &t->head[ixfr_rr_hash(img, t->first + i, t->buf) & t->mask];
    t->next[i] = *h;
    *h = i;
  }
  return true;
}
static bool ixfr_rrtab_has(const ixfr_rrtab_t *t, const zone_image_t *other, const zone_image_t *img, uint32_t rr) {
  for (uint32_t i = t->head[ixfr_rr_hash(img, rr, t->buf) & t->mask]; i != ZONE_IMAGE_NONE; i = t->next[i])
    if (ixfr_rr_equal(img, rr, other, t->first + i)) return true;
  return false;
}

/* Is RR `rr` of image `img` also in `other`, where its owner is name `id` (ZONE_IMAGE_NONE: the owner is not there)? */
static bool ixfr_rr_in(const zone_image_t *img, uint32_t rr, const zone_image_t *other, uint32_t id) {
  if (id == ZONE_IMAGE_NONE) return false;
  uint16_t type = zone_image_rr_type(img, rr);
  for (uint32_t k = zone_image_rrset_next(other, id, type, zone_image_name_first_rr(other, id)); k != ZONE_IMAGE_NONE;
       k = zone_image_rrset_next(other, id, type, k + 1))
    if (ixfr_rr_equal(img, rr, other, k)) return true;
  return false;
}

static bool ixfr_apex_serial(const zone_image_t *img, uint32_t *serial) {
  uint32_t rr = zone_image_apex_soa(img);
  zone_image_soa_t nums;
  if (rr == ZONE_IMAGE_NONE || zone_image_soa(img, rr, NULL, 0, NULL, 0, &nums) != 0) return false;
  *serial = nums.serial;
  return true;
}

#define IXFR_MAX_DELTA 10000

#define IXFR_FEW 16                /* so many RRs of a name, or records of a chain (ixfr_delete_record()), are looked through one by one */

/* Marks the RRs of name `id` of `img` that are not in `other` (its name `oid`) in the bitmap `set`, and adds their number to *n.  false: out of memory. */
static bool ixfr_mark(const zone_image_t *img, uint32_t id, const zone_image_t *other, uint32_t oid, uint8_t *set, size_t *n) {
  const uint32_t first = zone_image_name_first_rr(img, id), end = first + zone_image_name_rr_count(img, id);
  const bool many = oid != ZONE_IMAGE_NONE && end - first > IXFR_FEW && zone_image_name_rr_count(other, oid) > IXFR_FEW;
  ixfr_rrtab_t t;
  if (many && !ixfr_rrtab_make(&t, other, oid)) return false;
  for (uint32_t rr = first; rr < end; rr++) {
    long_work_step();
    if (many ? ixfr_rrtab_has(&t, other, img, rr) : ixfr_rr_in(img, rr, other, oid)) continue;
    set[rr >> 3] |= (uint8_t)(1u << (rr & 7));
    (*n)++;
  }
  if (many) ixfr_rrtab_free(&t);
  return true;
}

/* The names of both images along their canonical order (RFC 4034 §6.1), side by side: the RRs that only one of them has are marked in del / add.  No search in
 * the hash table of an image, which names chosen to collide make slow.  A name that the canonical order leaves out (zone_image_name_t.canon_rank) or that
 * has another text there is looked up.  false: more than IXFR_MAX_DELTA RRs differ, or out of memory. */
static bool ixfr_compare(const zone_image_t *oi, const zone_image_t *ni, uint8_t *del, uint8_t *add, size_t *n_del, size_t *n_add) {
  const bool ranked = oi->n_canon == oi->n_names && ni->n_canon == ni->n_names;
  const uint32_t oc = oi->n_names, nc = ni->n_names;
  *n_del = *n_add = 0;
  for (uint32_t i = 0, j = 0; i < oc || j < nc;) {
    long_work_step();
    const uint32_t o = i < oc ? (ranked ? zone_image_canon_name(oi, i) : i) : ZONE_IMAGE_NONE;
    const uint32_t n = j < nc ? (ranked ? zone_image_canon_name(ni, j) : j) : ZONE_IMAGE_NONE;
    const char *ot = o != ZONE_IMAGE_NONE ? zone_image_name_text(oi, o) : NULL, *nt = n != ZONE_IMAGE_NONE ? zone_image_name_text(ni, n) : NULL;
    const bool same = ranked && ot && nt && domain_names_match_ci(ot, nt);
    const int c = same || !ranked ? 0 : !ot ? 1 : !nt ? -1 : compare_canonical_name(ot, nt);
    const bool look = c == 0 && !same;
    if (ot && c <= 0) {
      if (!ixfr_mark(oi, o, ni, same ? n : look ? zone_image_find_name(ni, ot) : ZONE_IMAGE_NONE, del, n_del)) return false;
      i++;
    }
    if (nt && c >= 0) {
      if (!ixfr_mark(ni, n, oi, same ? o : look ? zone_image_find_name(oi, nt) : ZONE_IMAGE_NONE, add, n_add)) return false;
      j++;
    }
    if (*n_del + *n_add > IXFR_MAX_DELTA) return false;
  }
  return true;
}

/* The `n` RRs marked in `set`, in file order. */
static uint32_t *ixfr_collect(const zone_image_t *img, const uint8_t *set, size_t n) {
  uint32_t *out = malloc((n ? n : 1) * sizeof(uint32_t));
  size_t k = 0;
  for (uint32_t seq = 0; out && k < n; seq++) {
    const uint32_t rr = zone_image_seq_rr(img, seq);
    if (set[rr >> 3] & (1u << (rr & 7))) out[k++] = rr;
  }
  return out;
}

static int ixfr_fill(const zone_image_t *img, const uint32_t *rrs, size_t n, dns_record_t *out, zone_arena_t *arena) {
  for (size_t i = 0; i < n; i++)
    if (zone_image_rr_to_record(img, rrs[i], arena, &out[i]) != 0) return -1;
  return 0;
}

/* 0.7 B2, K-6: the memory of a difference.  The first pool of its arena used to be (records * 512 + 1024) bytes and the whole capacity was charged to the
 * zone memory totals: 3.1 KB for a difference of one SOA.  The pool is now sized from the records it will hold (ixfr_rr_arena_estimate(), at least
 * IXFR_POOL_FLOOR) and the charge is what is used: the pools up to the end of the allocations in the last one, the blocks' own overhead included
 * (ixfr_txn_bytes()).  The figure is computed once, when the difference is put in the history, kept in txn->bytes and given back as it is (free_ixfr_txn()),
 * so a charge and its release cannot differ. */
#define IXFR_POOL_FLOOR 256
#define IXFR_POOL_MAX (64 * 1024)
#define IXFR_BLOCK_OVERHEAD 16          /* the header and rounding of a malloc block, counted for every block the difference holds */

/* What the text record made from RR `rr` takes in the arena (zone_image_rr_to_record()), measured: an A record 80 bytes, a 10-character owner name with an SOA
 * 320, NS / MX / PTR / AAAA 100 - 130, a DS with a 32-byte digest 256, a TXT of 37 bytes 160; the owner name is kept once more, the RDATA as text and as a wire
 * form, the numbers as strings.  An estimate that errs on the high side: too low costs another pool (at least 1 KB), too high some unused bytes at the end
 * (not charged). */
static size_t ixfr_rr_arena_estimate(const zone_image_t *img, uint32_t rr) {
  return 96 + 2 * strlen(zone_image_name_text(img, zone_image_rr_name(img, rr))) + 4 * (size_t)zone_image_rr_rdlen(img, rr);
}

/* the bytes of the arena's pools that hold data (the pools before the last one in full: their unused ends are resident too) */
static size_t ixfr_arena_used(const zone_arena_t *a) {
  if (a->data_pool_count == 0) return 0;
  return a->pool_bytes - (a->current_pool_cap - a->current_pool_idx);
}

/* what a difference holds, for the zone memory totals: the transaction, its two record arrays, the data in its arena and the pool table, and the overhead of
 * each of those blocks */
static size_t ixfr_txn_bytes(const ixfr_txn_t *t) {
  size_t blocks = 1 + (t->deleted ? 1 : 0) + (t->added ? 1 : 0) + (size_t)t->arena.data_pool_count + (t->arena.data_pools ? 1 : 0);
  size_t table = t->arena.data_pools ? (size_t)t->arena.data_pool_cap * sizeof(char *) : 0;
  return sizeof(*t) + ((size_t)t->deleted_count + (size_t)t->added_count) * sizeof(dns_record_t) + table + ixfr_arena_used(&t->arena) + blocks * IXFR_BLOCK_OVERHEAD;
}

/* what a difference adds to ixfr_history_t.units */
static uint32_t ixfr_txn_units(const ixfr_txn_t *t) { return (uint32_t)(t->bytes / IXFR_HISTORY_UNIT); }

static void ixfr_txn_release(ixfr_txn_t *txn) {
  if (txn && atomic_fetch_sub_explicit(&txn->ref_count, 1, memory_order_acq_rel) == 1) free_ixfr_txn(txn);
}

/* Change the ring to `newcap` slots (h->lock held), keeping the newest diffs in order (oldest first, from slot 0). */
static int ixfr_ring_resize(ixfr_history_t *h, int newcap) {
  ixfr_txn_t **ring = NULL;
  if (newcap > 0) {
    ring = calloc((size_t)newcap, sizeof(*ring));
    if (!ring) return -1;
  }
  int keep = h->count < newcap ? h->count : newcap;
  for (int i = 0; i < h->count; i++) {
    ixfr_txn_t *t = h->entries[(h->head + h->cap - h->count + i) % h->cap];
    if (i >= h->count - keep) ring[i - (h->count - keep)] = t;
    else if (t) { /* the oldest ones go */
      atomic_fetch_sub_explicit(&h->units, ixfr_txn_units(t), memory_order_relaxed);
      ixfr_txn_release(t);
    }
  }
  free(h->entries);
  h->entries = ring;
  h->cap = (uint8_t)newcap;
  h->count = (uint8_t)keep;
  h->head = (uint8_t)(newcap > 0 ? keep % newcap : 0);
  return 0;
}

void ixfr_history_set_depth(zone_db_entry_t *entry, int depth) {
  if (depth < 0) depth = 0;
  if (depth > MAX_IXFR_HISTORY) depth = MAX_IXFR_HISTORY;
  ixfr_history_t *h = &entry->ixfr_history;
  pthread_mutex_lock(&h->lock);
  h->depth_p1 = (uint8_t)(depth + 1);
  /* a lower depth drops the oldest diffs now; a higher one grows the ring at the next stored diff */
  if (h->entries && depth < h->cap) (void)ixfr_ring_resize(h, depth);
  pthread_mutex_unlock(&h->lock);
}

void ixfr_history_init_depth(zone_db_entry_t *entry, int depth) {
  if (depth < 0) depth = 0;
  if (depth > MAX_IXFR_HISTORY) depth = MAX_IXFR_HISTORY;
  entry->ixfr_history.depth_p1 = (uint8_t)(depth + 1);     /* (no ring yet, nobody else: nothing to trim, nothing to lock) */
}

void ixfr_history_reset(zone_db_entry_t *entry) {
  ixfr_history_t *h = &entry->ixfr_history;
  pthread_mutex_lock(&h->lock);
  if (h->entries) (void)ixfr_ring_resize(h, 0);      /* (the ring is made again at the next stored diff) */
  pthread_mutex_unlock(&h->lock);
}

/* (no lock: the registry asks with its own held, and an empty history has not made one) */
uint64_t ixfr_history_bytes(const zone_db_entry_t *entry) {
  return (uint64_t)atomic_load_explicit(&entry->ixfr_history.units, memory_order_relaxed) * IXFR_HISTORY_UNIT;
}

void ixfr_history_clear(ixfr_history_t *h) {
  for (int i = 0; i < h->cap && h->entries; i++)
    if (h->entries[i]) free_ixfr_txn(h->entries[i]);
  free(h->entries);
  h->entries = NULL;
  h->cap = h->head = h->count = 0;
  atomic_store_explicit(&h->units, 0, memory_order_relaxed);
}

/* ---- the tag definitions of the configuration and IXFR ----
 * A zone whose records have $LOCATION / $ECS-SUBNET tags and whose data defines none of the kind is served with location-tags / ecs-tags of karidns.conf.  An
 * Extended AXFR (version 3) carries the definitions that count for the zone (xfr_copy_config_tags()); an IXFR carries records only.  So an IXFR is right
 * only for a secondary that has the definitions that count now, and those change with karidns.conf and with the first record of another tag. */

/* The configuration's definitions of `kind` for the zone, when the zone is served with them (its data has none).  Read section held. */
static const ecs_tag_def_t *zone_conf_tagdefs(server_config_t *cfg, const zone_db_entry_t *entry, const zone_image_t *img, int kind, int *n) {
  zone_image_tags_t own;
  *n = 0;
  zone_image_tags_open(img, kind, &own);
  if (!cfg || own.left > 0) return NULL;
  const zone_ext_t *x = zext(zone_entry_config(cfg, entry));
  const bool ecs = kind == ZONE_IMAGE_TAGS_ECS;
  const ecs_tag_def_t *d = ecs ? x->ecs_tags : x->location_tags;
  *n = ecs ? x->ecs_tag_count : x->location_tag_count;
  if (!d) {
    d = ecs ? cfg->ecs_tags : cfg->location_tags;
    *n = ecs ? cfg->ecs_tag_count : cfg->location_tag_count;
  }
  return d;
}

/* The definitions that count for this version of the zone now, as a number: 0 when none of its records depends on definitions of the configuration */
static uint32_t ixfr_tags_now(server_config_t *cfg, const zone_db_entry_t *entry, const zone_image_t *img) {      /* (in a read section) */
  if (!(img->flags & ZONE_IMAGE_F_VIEW)) return 0;
  uint64_t h = 0;
  for (int kind = ZONE_IMAGE_TAGS_LOCATION; kind <= ZONE_IMAGE_TAGS_ECS; kind++) {
    zone_image_tags_t own;
    zone_image_tags_open(img, kind, &own);
    if (own.left > 0) continue;
    int nd = 0;
    const ecs_tag_def_t *d = zone_conf_tagdefs(cfg, entry, img, kind, &nd);
    zone_tag_range_t *r = NULL;
    size_t n = 0;
    const int rc = zone_image_tag_ranges(img, kind, d, nd, &r, &n);
    if (rc < 0) {                           /* out of memory: nothing is known, so no secondary gets an IXFR */
      h = IXFR_TAGS_UNKNOWN;
      break;
    }
    if (rc > 0) h = zone_build_hash(kind ? "ecs" : "location", h ^ (nd > 0));
    for (size_t i = 0; i < n; i++) {
      const cidr_entry_t *c = &r[i].cidr->parsed;
      const uint8_t head[3] = { c->is_any, c->family == AF_INET6, c->prefix };
      h = zone_build_hash_data(c->addr, sizeof(c->addr), zone_build_hash_data(head, sizeof(head), zone_build_hash(r[i].def->tag, h)));
    }
    free(r);
  }
  const uint32_t v = (uint32_t)(h ^ h >> 32);
  return h <= IXFR_TAGS_UNKNOWN ? (uint32_t)h : v <= IXFR_TAGS_UNKNOWN ? v + 2 : v;
}

/* A secondary asks for the zone while the definitions that count are `now`.  When they are not those of the last version, secondaries with the old ones and
 * (after this transfer) with the new ones have the same serial: no difference that is kept, nor the next one, may be sent to any of them.  A history that a
 * restart made empty is the same case: the secondaries have the definitions from before. */
static void ixfr_tags_seen(zone_db_entry_t *entry, uint32_t now) {
  ixfr_history_t *h = &entry->ixfr_history;
  if (now == 0) return;                     /* (whatever a secondary has, it changes no answer) */
  pthread_mutex_lock(&h->lock);
  zone_x_t *x = zone_x_need(entry);         /* (no memory: 0 stays, which is not `now` either) */
  if (!x || x->ixfr_tags != now) {
    if (x) x->ixfr_tags = IXFR_TAGS_UNKNOWN;
    if (h->entries) (void)ixfr_ring_resize(h, 0);
  }
  pthread_mutex_unlock(&h->lock);
}

/* A new version is published whose definitions are `now` (lock held).  false: a secondary that has the version before it may have other definitions, so the
 * difference is not kept, and neither are the older ones: it gets the whole zone. */
static bool ixfr_tags_publish(zone_db_entry_t *entry, uint32_t now) {
  ixfr_history_t *h = &entry->ixfr_history;
  zone_x_t *x = now ? zone_x_need(entry) : zone_x(entry);
  const bool same = now == 0 || (x && now == x->ixfr_tags && now != IXFR_TAGS_UNKNOWN);
  if (x) x->ixfr_tags = now;
  if (!same && h->entries) (void)ixfr_ring_resize(h, 0);
  return same;
}

/* Compare the published image of old_ver with the new one and keep the difference in the IXFR history of `entry`
 * (RFC 1995 §4: deletions and additions per version). Does nothing when the zone keeps no history (ixfr-history 0), a
 * serial is missing or not newer, or when the difference is larger than IXFR_MAX_DELTA RRs. */
/* Design note (review dns_axfr_ixfr.c [16]): the two images are compared in full, with the zone's writer_lock held by the caller, once per
 * published version.  The cost is in proportion to the size of the two versions, also with many RRs at one name (ixfr_rrtab_t); the comparison stops after the name at which the difference passes IXFR_MAX_DELTA
 * RRs (then there is no history entry and a secondary gets an AXFR), and it is paid by the writer (UPDATE, reload, transfer), never by the query path. */
/* ---- 0.8: the rules for the transfers and IXFR ----
 * A difference has the records of before, those that were deleted.  Who may transfer the zone now, and could not when it had them, is not to get them.  So a history belongs to the rules it was made
 * under (zone_transfer_rules(): allow-transfer and what decides with it, the lists and the secrets of the keys it names, who comes to the view): with other ones it is thrown away, at the next request
 * or difference, whichever comes first, and the client gets the whole zone. */
uint64_t ixfr_rules_of(server_config_t *cfg, const zone_db_entry_t *entry) {
  zone_config_t member;
  return zone_transfer_rules(cfg, zone_transfer_config(cfg, entry, &member), entry->domain, zone_vname(entry));
}
void zone_rules_note(zone_db_entry_t *entry) {
  rcu_aux_read_lock();
  zone_version_t *const v = atomic_load_explicit(&entry->rcu.active, memory_order_acquire);
  /* (the first ones: two changes in a row can belong to one installation, and nobody was served under what was between them) */
  if (v && v->image && v->image->n_rrs > 0 && atomic_load_explicit(&v->rules_before, memory_order_relaxed) == 0)
    atomic_store_explicit(&v->rules_before, rules_mark(ixfr_rules_of(acquire_config_snapshot(), entry)), memory_order_release);
  rcu_aux_read_unlock();
}
/* With the lock of the history: differences that were made under other rules than these go.  The rules are kept in the differences: a zone that has none has nothing to throw away, and needs no memory to
 * know that (a million zones of the database that change have no more than their entry) */
static void ixfr_rules_keep(ixfr_history_t *h, uint64_t rules) {
  if (h->count > 0 && h->entries[(h->head + h->cap - 1) % h->cap]->rules != rules) (void)ixfr_ring_resize(h, 0);
}

void compute_ixfr_diff(zone_db_entry_t *entry, const zone_version_t *old_ver, const zone_version_t *new_ver) {
  const zone_image_t *oi = old_ver ? old_ver->image : NULL, *ni = new_ver ? new_ver->image : NULL;
  if (!oi || !ni) return;
  pthread_mutex_lock(&entry->ixfr_history.lock);
  int depth = ixfr_history_depth(&entry->ixfr_history);
  pthread_mutex_unlock(&entry->ixfr_history.lock);
  if (depth == 0) return;
  uint32_t old_serial = 0, new_serial = 0;
  /* a missing SOA is told by the return value: serial 0 is a legal serial (RFC 1982 §3.1 has no special value), so a zone that goes 0 -> 1 has a history */
  if (!ixfr_apex_serial(oi, &old_serial) || !ixfr_apex_serial(ni, &new_serial)) return;
  if ((int32_t)(new_serial - old_serial) <= 0) return;

  uint32_t *del_rr = NULL, *add_rr = NULL;
  size_t del_count = 0, add_count = 0;
  ixfr_txn_t *txn = NULL;
  uint8_t *del_set = calloc((size_t)oi->n_rrs / 8 + 1, 1), *add_set = calloc((size_t)ni->n_rrs / 8 + 1, 1);   /* one bit for each RR */
  if (!del_set || !add_set || !ixfr_compare(oi, ni, del_set, add_set, &del_count, &add_count)) goto out;
  del_rr = ixfr_collect(oi, del_set, del_count);
  add_rr = ixfr_collect(ni, add_set, add_count);
  if (!del_rr || !add_rr) goto out;

  txn = calloc(1, sizeof(ixfr_txn_t));
  if (!txn) goto out;
  zone_arena_init(&txn->arena);
  /* S4: a small difference does not get a 64 KiB first pool; K-6: the size follows the records (a difference of one SOA needs a few hundred bytes) */
  size_t pool_est = 0;
  for (size_t i = 0; i < del_count; i++) pool_est += ixfr_rr_arena_estimate(oi, del_rr[i]);
  for (size_t i = 0; i < add_count; i++) pool_est += ixfr_rr_arena_estimate(ni, add_rr[i]);
  txn->arena.first_pool_cap = pool_est < IXFR_POOL_FLOOR ? IXFR_POOL_FLOOR : pool_est > IXFR_POOL_MAX ? IXFR_POOL_MAX : pool_est;
  /* the records live in the transaction's own arena: the images are freed with their versions */
  if (del_count > 0) txn->deleted = calloc(del_count, sizeof(dns_record_t));
  if (add_count > 0) txn->added = calloc(add_count, sizeof(dns_record_t));
  if ((del_count > 0 && !txn->deleted) || (add_count > 0 && !txn->added) ||
      ixfr_fill(oi, del_rr, del_count, txn->deleted, &txn->arena) != 0 ||
      ixfr_fill(ni, add_rr, add_count, txn->added, &txn->arena) != 0) {
    syslog(LOG_WARNING, "[IXFR] zone '%s': could not record the difference between serial %u and %u", entry->domain,
           old_serial, new_serial);
    free_ixfr_txn(txn);
    txn = NULL;
    goto out;
  }
  txn->old_serial = old_serial;
  txn->new_serial = new_serial;
  txn->deleted_count = (int)del_count;
  txn->added_count = (int)add_count;
  atomic_init(&txn->ref_count, 1);

  rcu_aux_read_lock();                      /* (the configuration is read in a read section only; they nest) */
  server_config_t *const cfg = acquire_config_snapshot();
  const uint32_t tags = ixfr_tags_now(cfg, entry, ni);
  const uint64_t rules = ixfr_rules_of(cfg, entry);
  rcu_aux_read_unlock();
  ixfr_history_t *h = &entry->ixfr_history;
  pthread_mutex_lock(&h->lock);
  depth = ixfr_history_depth(h); /* may have changed while the diff was computed */
  if (!ixfr_tags_publish(entry, tags)) depth = 0;
  ixfr_rules_keep(h, rules);
  const uint32_t was = atomic_load_explicit(&old_ver->rules_before, memory_order_acquire);
  if (was && was != rules_mark(rules)) {                /* other settings came with the new version, or since the old one was published: the old one can have records that are not for who is let in now (zone_rules_note()) */
    if (h->entries) (void)ixfr_ring_resize(h, 0);
    depth = 0;
  }
  /* the ring is made on the first diff, with the configured size; a raised depth grows it here */
  if (depth > 0 && (!h->entries || h->cap < depth) && ixfr_ring_resize(h, depth) != 0) depth = 0;
  if (depth == 0) {
    pthread_mutex_unlock(&h->lock);
    free_ixfr_txn(txn);
    goto out;
  }
  if (h->count == h->cap) {
    atomic_fetch_sub_explicit(&h->units, ixfr_txn_units(h->entries[h->head]), memory_order_relaxed);
    ixfr_txn_release(h->entries[h->head]);
  } else {
    h->count++;
  }
  txn->rules = rules;
  h->entries[h->head] = txn;
  h->head = (uint8_t)((h->head + 1) % h->cap);
  /* D1a (8.1): what the history holds counts as resident while the difference is in it (free_ixfr_txn() gives it back) */
  txn->bytes = ixfr_txn_bytes(txn);
  atomic_fetch_add_explicit(&h->units, ixfr_txn_units(txn), memory_order_relaxed);
  txn->acct = (int8_t)(1 + zone_resident_class(entry));
  zone_bytes_resident_add(txn->acct - 1, (int64_t)txn->bytes);
  pthread_mutex_unlock(&h->lock);
out:
  free(del_set);
  free(add_set);
  free(del_rr);
  free(add_rr);
}

static const char *xfr_rcode_name(unsigned rcode) { return dns_rcode_name(rcode); }

/* ---- batch 14: category xfer-out (BIND lib/ns/xfrout.c, xfrout_log(): "transfer of 'zone/IN': text", prefixed by the client) ----
 * The transfer thread has no ring and logs at once (logev_post() routes it); a TCP worker or the UDP path of the engine puts a record into its ring.
 * Levels follow BIND: started / ended / fallback to AXFR info, refusals and bad requests info or error, an up-to-date poll debug 1, provide-ixfr no debug 4. */

/* qclass: the class of the request (every zone here is IN, but a request of another class is refused and logged with its own class, as BIND names the
 * class of the view it looked in) */
static void xfr_log_c(int level, const char *client_ip, int client_port, const char *domain, uint16_t qclass, const char *fmt, ...) __attribute__((format(printf, 6, 7)));
static void xfr_log_c(int level, const char *client_ip, int client_port, const char *domain, uint16_t qclass, const char *fmt, ...) {
  if (!logev_wanted(LOGC_XFER_OUT, level)) return;
  char zn[300], txt[200], cb[16];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(txt, sizeof(txt), fmt, ap);
  va_end(ap);
  logev_name_text(domain, zn, sizeof(zn));
  logev_post(LOGC_XFER_OUT, level, client_ip, client_port, "transfer of '%s/%s': %s", zn, dns_class_text(qclass, cb, sizeof(cb)), txt);
}
/* a transfer that runs is always of a zone of class IN */
#define xfr_log(level, client_ip, client_port, domain, ...) xfr_log_c(level, client_ip, client_port, domain, 1, __VA_ARGS__)

/* the client of a connection as text; the port (0: not an IP address) */
static int xfr_client_text(const struct sockaddr_storage *a, char *ip, size_t n) {
  if (n) ip[0] = '\0';
  if (!a || (a->ss_family != AF_INET && a->ss_family != AF_INET6)) return 0;
  char t[IP_TEXT_SIZE];
  (void)client_ip_text(a, t);                    /* (no sprintf: dns_cidr.h) */
  if (n) snprintf(ip, n, "%s", t);
  return a->ss_family == AF_INET ? ntohs(((const struct sockaddr_in *)a)->sin_port) : ntohs(((const struct sockaddr_in6 *)a)->sin6_port);
}

void xfr_log_denied(const char *client_ip, int client_port, const char *zone, uint16_t qclass, uint16_t qtype, int why, uint32_t limit) {
  const char *mn = qtype == 251 ? "IXFR" : "AXFR";
  const char *ip = client_ip;
  const int port = client_port;
  /* every line names the class of the request (qclass), not IN: a refused request of class CH is logged as 'z/CH' */
  switch (why) {
    case XD_ACL:                       /* lib/ns/client.c ns_client_checkacl(): "zone transfer 'z/AXFR/IN' denied", ERROR, category security */
      if (logev_wanted(LOGC_XFER_OUT, LOG_LVL_ERROR)) {
        char zn[300], cb[16];
        logev_name_text(zone, zn, sizeof(zn));
        logev_post(LOGC_SECURITY, LOG_LVL_ERROR, ip, port, "zone transfer '%s/%s/%s' denied", zn, mn, dns_class_text(qclass, cb, sizeof(cb)));
      }
      break;
    case XD_NOZONE: xfr_log_c(LOG_LVL_INFO, ip, port, zone, qclass, "bad zone transfer request: non-authoritative zone (REFUSED)"); break;
    case XD_TSIG_FORMERR: xfr_log_c(LOG_LVL_INFO, ip, port, zone, qclass, "bad zone transfer request: the TSIG record cannot be parsed (FORMERR)"); break;
    case XD_TSIG_NOTAUTH: xfr_log_c(LOG_LVL_INFO, ip, port, zone, qclass, "bad zone transfer request: TSIG verification failed (NOTAUTH)"); break;
    case XD_BADVERS: xfr_log_c(LOG_LVL_INFO, ip, port, zone, qclass, "bad zone transfer request: unsupported EDNS version (BADVERS)"); break;
    case XD_QUOTA:                     /* xfrout.c: "%s request denied: %s", WARNING */
      xfr_log_c(LOG_LVL_WARNING, ip, port, zone, qclass, "%s request denied: quota reached (transfers-out %u)", mn, (unsigned)limit);
      break;
    case XD_NO_THREAD: xfr_log_c(LOG_LVL_ERROR, ip, port, zone, qclass, "%s request denied: cannot start a thread for the transfer", mn); break;
    case XD_NO_MEMORY: xfr_log_c(LOG_LVL_ERROR, ip, port, zone, qclass, "%s request denied: out of memory", mn); break;
    case XD_TLS_VERSION: xfr_log_c(LOG_LVL_INFO, ip, port, zone, qclass, "%s request denied: zone transfers over TLS need TLS 1.3 (REFUSED)", mn); break;
    case XD_TLS_ALPN: xfr_log_c(LOG_LVL_INFO, ip, port, zone, qclass, "%s request denied: zone transfers over TLS need ALPN dot (REFUSED)", mn); break;
    case XD_CHANNELS: xfr_log_c(LOG_LVL_WARNING, ip, port, zone, qclass, "%s request denied: quota reached (%u transfers over TLS at the same time)", mn, (unsigned)limit); break;
    case XD_UDP_AXFR: xfr_log_c(LOG_LVL_INFO, ip, port, zone, qclass, "bad zone transfer request: attempted AXFR over UDP (FORMERR)"); break;
    case XD_BAD_REQUEST:               /* RFC 5936 2.1, RFC 1995 3: the request is not shaped like a transfer request (xfr_request_shape()); `limit` is the reason */
      xfr_log_c(LOG_LVL_INFO, ip, port, zone, qclass, "bad zone transfer request: malformed request, %s (FORMERR)", xfr_shape_text((xfr_shape_t)limit));
      break;
    case XD_BAD_OPTION:                /* the EDNS errors the query path answers FORMERR (edns_request_opt_check(), edns_request_option_check()); `limit` is the reason */
      xfr_log_c(LOG_LVL_INFO, ip, port, zone, qclass, "bad zone transfer request: %s (FORMERR)", edns_req_err_text((edns_req_err_t)limit));
      break;
    default: break;
  }
}

void xfr_out_count(uint8_t transport, int result) {
  atomic_fetch_add_explicit(&g_xfr_out_total[transport == XFR_OVER_TLS][result], 1, memory_order_relaxed);
}

void xfr_log_udp_ixfr(const char *client_ip, int client_port, const char *zone, uint32_t client_serial, uint32_t serial, bool up_to_date, bool from_summary) {
  const char *where = from_summary ? ", answered from the zone summary (the data is not in memory)" : "";
  if (up_to_date)
    xfr_log(1, client_ip, client_port, zone, "IXFR poll up to date (serial %u)%s", (unsigned)serial, where);
  else
    xfr_log(LOG_LVL_INFO, client_ip, client_port, zone, "IXFR over UDP: serial %u is behind %u, answered with the SOA and TC=1 (the client retries over TCP)", (unsigned)client_serial, (unsigned)serial);
}

int xfr_check_response_header(const uint8_t *msg, size_t msg_len, axfr_session_t *session, const char *domain) {
  const char *qt = session->query_type == 251 ? "IXFR" : "AXFR";
  if (msg_len < DNS_HEADER_SIZE) {
    syslog(LOG_WARNING, "[AXFR] zone '%s': rejecting %s response: %zu bytes, shorter than a DNS header",
           domain, qt, msg_len);
    return -1;
  }
  /* RFC 5936 §2.2.1: ID は全メッセージで要求の ID、QR=1、OPCODE=0。違うものは別の応答として捨てる
   * (Note a)。1本の TCP 接続で要求は1つだけなので、転送を失敗にする。 */
  uint16_t id = (uint16_t)((msg[0] << 8) | msg[1]);
  if (id != session->query_id) {
    syslog(LOG_WARNING, "[AXFR] zone '%s': rejecting %s response: ID %u does not match the request ID %u",
           domain, qt, id, session->query_id);
    return -1;
  }
  if ((msg[2] & 0x80) == 0 || ((msg[2] >> 3) & 0x0F) != 0) {
    syslog(LOG_WARNING, "[AXFR] zone '%s': rejecting %s response: QR=%u OPCODE=%u (expected QR=1 OPCODE=0)",
           domain, qt, (unsigned)(msg[2] >> 7), (unsigned)((msg[2] >> 3) & 0x0F));
    return -1;
  }
  uint16_t qdcount = (uint16_t)((msg[4] << 8) | msg[5]);
  bool first = !session->got_first_msg;
  session->got_first_msg = true;
  /* RFC 5936 §2.2.1, §2.2.2: 最初のメッセージとエラー応答は QDCOUNT=1 で要求の質問を写す。
   * 後続のメッセージは 0 か 1。 */
  unsigned rcode = msg[3] & 0x0F;
  /* An error response with no question section (a primary that did not parse the request: FORMERR / NOTIMP) is still the answer to the
   * request, so the rcode is recorded and the caller can fall back from IXFR to AXFR on it (BIND xfrin_recv_done() looks at the rcode
   * before it checks the question section). */
  if (qdcount > 1 || (qdcount == 0 && first && rcode == 0)) {
    syslog(LOG_WARNING, "[AXFR] zone '%s': rejecting %s response: QDCOUNT %u", domain, qt, qdcount);
    return -1;
  }
  if (qdcount == 1) {
    char qname[DNS_NAME_TEXT_SIZE];
    size_t q_end;
    if (expand_wire_name_to_buffer(msg, msg_len, DNS_HEADER_SIZE, &q_end, qname, sizeof(qname)) < 0 ||
        q_end + 4 > msg_len) {
      syslog(LOG_WARNING, "[AXFR] zone '%s': rejecting %s response: malformed question section", domain, qt);
      return -1;
    }
    uint16_t rtype = (uint16_t)((msg[q_end] << 8) | msg[q_end + 1]);
    uint16_t rclass = (uint16_t)((msg[q_end + 2] << 8) | msg[q_end + 3]);
    if (!domain_names_match_ci(qname, domain) || rtype != session->query_type || rclass != 1) {
      syslog(LOG_WARNING, "[AXFR] zone '%s': rejecting %s response: question '%s' type %u class %u does not "
             "match the request", domain, qt, qname, rtype, rclass);
      return -1;
    }
  }
  /* RFC 5936 §2.2.1 Note e): エラーの RCODE ならその場で転送を終える (タイムアウトを待たない) */
  if (rcode != 0) {
    session->rcode = (uint8_t)rcode;
    syslog(LOG_WARNING, "[AXFR] zone '%s': primary answered the %s request with %s (%u)",
           domain, qt, xfr_rcode_name(rcode), rcode);
    return 1;
  }
  return 0;
}

/* B8: a record of the Extended AXFR stream of the database loader that the Backend will not take; -1 for parse_xfr_packet() */
static int xfr_ext_reject(const char *domain, const char *what) {
  syslog(LOG_WARNING, "[AXFR] zone '%s': rejecting transfer: %s", domain, what);
  return -1;
}

/* IXFR: the records of the zone that is being changed, by name, so that a deletion does not compare every record of the zone: the hash table and the chains
 * that the thaw of the zone made (build_zone_index(); it makes them again at the install).  An added record is entered as it comes, and a new SOA takes the
 * place of the old one in its chain (parse_xfr_packet()). */
static void ixfr_index_add(zone_arena_t *a, size_t i) {
  dns_record_t *r = &a->records[i];
  if (!a->hash_table) return;
  int *head = zone_arena_slot(a, r->name);
  r->next_record = *head;
  *head = (int)i;
}

static bool ixfr_index_make(zone_arena_t *a) {
  size_t size = 8;
  while (size < a->count * 2) size *= 2;
  int *tab = malloc(sizeof(int) * size);
  if (!tab) return false;
  free(a->hash_table);
  a->hash_table = tab;
  a->hash_size = size;
  for (size_t i = 0; i < size; i++) tab[i] = -1;
  for (size_t i = 0; i < a->count; i++) ixfr_index_add(a, i);
  return true;
}

/* The records of a name with many records, by a keyed hash of all that compare_records() looks at but the TTL (struct ixfr_same): a record is in the chain of its name or in one of these.  A chain that a deletion
 * would have to look through for more than IXFR_FEW records goes over, without its SOA records (parse_xfr_packet() replaces them in place); what is added later starts in the chain of the name again. */
/* room for n more: 1, or 0 = no memory for it; -1 = no memory half way, the transfer cannot go on.  The table is of the zone's arena, which goes with the transfer */
static int ixfr_same_room(zone_arena_t *a, struct ixfr_same *s, size_t n) {
  if (s->tab && s->n + n <= s->size) return 1;
  size_t size = 256;
  while (size < (s->n + n) * 2) size *= 2;
  int *tab = arena_alloc(a, size * sizeof(*tab));
  if (!tab) return 0;
  for (size_t i = 0; i < size; i++) tab[i] = -1;
  for (size_t i = 0; s->tab && i < s->size; i++) {
    while (s->tab[i] != -1) {
      uint64_t h;
      const int k = s->tab[i];
      if (!dns_record_same_hash(&a->records[k], &h)) return -1;
      s->tab[i] = a->records[k].next_record;
      a->records[k].next_record = tab[h & (size - 1)];
      tab[h & (size - 1)] = k;
    }
  }
  s->tab = tab;
  s->size = size;
  return 1;
}
/* the chain of a name that is about to be looked through; without room it stays as it is.  false: the transfer cannot go on */
static bool ixfr_chain_split(zone_arena_t *a, struct ixfr_same *s, const char *name) {
  int *const slot = zone_arena_slot(a, name);
  size_t n = 0;
  for (int k = *slot; k != -1 && n <= IXFR_FEW; k = a->records[k].next_record) n++;
  if (n <= IXFR_FEW) return true;
  n = 0;
  for (int k = *slot; k != -1; k = a->records[k].next_record) n += a->records[k].type_code != 6;
  const int room = n ? ixfr_same_room(a, s, n) : 0;
  if (room <= 0) return room == 0;
  for (int *l = slot; *l != -1;) {
    const int k = *l;
    dns_record_t *const r = &a->records[k];
    uint64_t h;
    if (r->type_code == 6) {
      l = &r->next_record;
      continue;
    }
    if (!dns_record_same_hash(r, &h)) return false;
    *l = r->next_record;
    r->next_record = s->tab[h & (s->size - 1)];
    s->tab[h & (s->size - 1)] = k;
    s->n++;
  }
  return true;
}

/* Takes the record that equals rec (but for its TTL) out of the zone: the first one, and the last record of the zone takes its place.
 * 1 = done, 0 = the zone has no such record, -1 = out of memory. */
static int ixfr_delete_record(zone_arena_t *a, struct ixfr_same *s, const dns_record_t *rec) {
  if (!a->hash_table || a->count > a->hash_size) {       /* (every record is in the chain of its name again) */
    if (!ixfr_index_make(a)) return -1;
    memset(s, 0, sizeof(*s));
  }
  if (a->count == 0) return 0;
  if (!ixfr_chain_split(a, s, rec->name) || !ixfr_chain_split(a, s, a->records[a->count - 1].name)) return -1;
  int *at = NULL;                                        /* the link that leads to the record */
  for (int *l = zone_arena_slot(a, rec->name); *l != -1; l = &a->records[*l].next_record)
    if ((!at || *l < *at) && compare_records(&a->records[*l], rec, true)) at = l;
  if (s->n) {
    uint64_t h;
    if (!dns_record_same_hash(rec, &h)) return -1;
    const int *const in_chain = at;
    for (int *l = &s->tab[h & (s->size - 1)]; *l != -1; l = &a->records[*l].next_record)
      if ((!at || *l < *at) && compare_records(&a->records[*l], rec, true)) at = l;
    if (at != in_chain) s->n--;
  }
  if (!at) return 0;
  const int k = *at, last = (int)--a->count;
  *at = a->records[k].next_record;
  if (k != last) {
    int *l = zone_arena_slot(a, a->records[last].name);
    while (*l != -1 && *l != last) l = &a->records[*l].next_record;
    if (*l != last && s->n) {
      uint64_t h;
      if (!dns_record_same_hash(&a->records[last], &h)) return -1;
      l = &s->tab[h & (s->size - 1)];
      while (*l != -1 && *l != last) l = &a->records[*l].next_record;
    }
    if (*l == last) *l = k;
    a->records[k] = a->records[last];
  }
  return 1;
}

/* The same for every record that equals rec: a zone transferred by 0.7 can hold one RR twice (RFC 2181 section 5 knows it once), and its primary deletes it once.
 * 1 = done, 0 = the zone has no such record, -1 = out of memory. */
static int ixfr_delete_equal(zone_arena_t *a, struct ixfr_same *s, const dns_record_t *rec) {
  const int first = ixfr_delete_record(a, s, rec);
  int more = first;
  while (more == 1) more = ixfr_delete_record(a, s, rec);
  return more < 0 ? -1 : first;
}

int parse_xfr_packet(const uint8_t *packet, size_t packet_len,
                     zone_arena_t *standby, const zone_version_t *active,
                     axfr_session_t *session, const char *domain) {
  /* 拒否する経路では、運用者が原因を探せるよう必ずゾーン名と理由をログに出す (R-27) */
  if (packet_len < DNS_HEADER_SIZE) {
    syslog(LOG_WARNING, "[AXFR] zone '%s': rejecting transfer message: %zu bytes, shorter than a DNS header",
           domain, packet_len);
    return -1;
  }
  uint16_t qdcount = (packet[4] << 8) | packet[5],
           ancount = (packet[6] << 8) | packet[7];
  size_t offset = DNS_HEADER_SIZE;
  // RFC 5936 §2.2: Even on subsequent messages (session->soa_count > 0),
  // master implementations may include the question section (QDCOUNT > 0).
  // Safely skip any question records present in the packet.
  for (int i = 0; i < qdcount; i++) {
    size_t next_offset;
    if (skip_wire_name(packet, packet_len, offset, &next_offset) != 0 || next_offset + 4 > packet_len) {
      syslog(LOG_WARNING, "[AXFR] zone '%s': rejecting transfer message: malformed question section", domain);
      return -1;
    }
    offset = next_offset + 4;
  }

  // Check EDNS OPT Option 65153 (and RFC 7314 EXPIRE) on the initial packet
  if (session->soa_count == 0) {
    uint16_t nscount = (packet[8] << 8) | packet[9];
    uint16_t arcount = (packet[10] << 8) | packet[11];
    if (arcount > 0) {
      edns_info_t edns = {0};
      if (parse_edns_opt(packet, packet_len, qdcount, ancount, nscount, arcount, &edns) == 0) {
        if (edns.has_expire_value) {
          session->has_expire = true;
          session->expire = edns.expire_value;
        }
        if (edns.has_karidns_ext && KARIDNS_EXT_VERSION_OK(edns.karidns_ext_version)) {
          uint32_t exp_hash = calc_fnv1a_str(domain);
          if (edns.karidns_ext_hash == exp_hash) {
            session->is_extended_mode = true;
            session->ext_version = edns.karidns_ext_version;
          }
        }
      }
    }
  }

  bool trailing = false;      /* the final SOA was not the last RR of the message */
  for (int i = 0; i < ancount; i++) {
    long_work_step();
    if (standby->count >= standby->records_cap) {
      size_t new_cap =
          standby->records_cap == 0 ? 16 : standby->records_cap * 2;
      dns_record_t *const new_records = dns_records_grow(standby->records, standby->records_cap, new_cap);
      if (!new_records) {
        syslog(LOG_ERR, "[AXFR] zone '%s': out of memory storing %zu records", domain, standby->count);
        return -1;
      }
      standby->records = new_records;
      standby->records_cap = new_cap;
    }
    dns_record_t *rec = &standby->records[standby->count];
    memset(rec, 0, sizeof(*rec));
    uint16_t type;
    if (parse_resource_record(packet, packet_len, &offset, standby, rec,
                              &type) != 0) {
      syslog(LOG_WARNING, "[AXFR] zone '%s': rejecting transfer message: malformed answer RR %d of %u",
             domain, i + 1, ancount);
      return -1;
    }
    standby->count++;

    // KariDNS Extended AXFR record interception:
    bool wrapped_soa = false; /* a 65406 wrapper around an apex SOA RR: a body RR of a version 3 stream, never the frame */
    /* Class 65302 is the extension's own class: a primary that did not answer our Extended AXFR option (EDNS option 65153, checked above
     * on the first message) must not send it, whatever it claims.  (The database loader sends zone images since 0.7 M3: no record of this class comes from it.) */
    if (rec->class_val == DNS_CLASS_KARIDNS_EXT && !session->is_extended_mode)
      return xfr_ext_reject(domain, "an Extended AXFR record (class 65302) in a transfer that was not negotiated as extended");
    if (rec->class_val == DNS_CLASS_KARIDNS_EXT) {
      if (type == DNS_TYPE_KARIDNS_LOC_STATE) {
        standby->count--;
        session->ext_records++;
        if (rec->generic_data && rec->generic_len > 0) {
          size_t copy_len = rec->generic_len < sizeof(session->current_loc_tag) - 1 ? rec->generic_len : sizeof(session->current_loc_tag) - 1;
          memcpy(session->current_loc_tag, rec->generic_data, copy_len);
          session->current_loc_tag[copy_len] = '\0';
          session->has_current_loc_tag = true;
        } else {
          session->current_loc_tag[0] = '\0';
          session->has_current_loc_tag = false;
        }
        continue;
      } else if (type == DNS_TYPE_KARIDNS_ECS_STATE) {
        standby->count--;
        session->ext_records++;
        if (rec->generic_data && rec->generic_len > 0) {
          size_t copy_len = rec->generic_len < sizeof(session->current_ecs_tag) - 1 ? rec->generic_len : sizeof(session->current_ecs_tag) - 1;
          memcpy(session->current_ecs_tag, rec->generic_data, copy_len);
          session->current_ecs_tag[copy_len] = '\0';
          session->has_current_ecs_tag = true;
        } else {
          session->current_ecs_tag[0] = '\0';
          session->has_current_ecs_tag = false;
        }
        continue;
      } else if (type == DNS_TYPE_KARIDNS_LOC_TAGDEF || type == DNS_TYPE_KARIDNS_ECS_TAGDEF) {
        /* I3: a definition per record; the number of definitions and of their CIDRs is bounded (XFR_TAGDEF_MAX,
         * XFR_TAGDEF_CIDR_MAX, the style of the TINYDNS_LOCDEF limit below) on the loader's stream and on AXFR-in alike */
        bool loc = type == DNS_TYPE_KARIDNS_LOC_TAGDEF;
        ecs_tag_def_t **defs = loc ? &standby->bind_location_tags : &standby->bind_ecs_tags;
        int *ndefs = loc ? &standby->bind_location_tag_count : &standby->bind_ecs_tag_count;
        int *cap = loc ? &session->loc_tagdef_cap : &session->ecs_tagdef_cap;
        standby->count--;
        session->ext_records++;
        if (!unpack_tag_def_rdata(rec->generic_data, rec->generic_len, defs, ndefs, cap)) continue;
        if (*ndefs > XFR_TAGDEF_MAX)
          return xfr_ext_reject(domain, loc ? "more than 4096 LOC_TAGDEF records" : "more than 4096 ECS_TAGDEF records");
        session->tagdef_cidrs += (uint64_t)(*defs)[*ndefs - 1].cidr_count;
        if (session->tagdef_cidrs > XFR_TAGDEF_CIDR_MAX)
          return xfr_ext_reject(domain, "more than 65536 CIDRs in the LOC_TAGDEF / ECS_TAGDEF records");
        continue;
      } else if (type == DNS_TYPE_KARIDNS_ECS_TRUSTED) {
        standby->count--;
        session->ext_records++;
        /* F-60: at most XFR_ECS_TRUSTED_MAX of them, the array grown geometrically, and the list parsed once, when the zone image is made
         * (zone_image's freeze parses the strings when the builder has no parsed list): parsing the whole list again for every record made N
         * records cost O(N^2) */
        unpack_trusted_resolvers_rdata(rec->generic_data, rec->generic_len, &standby->bind_ecs_trusted_resolvers,
                                       &standby->bind_ecs_trusted_resolver_count, &session->trusted_cap);
        if (standby->bind_ecs_trusted_resolver_count > XFR_ECS_TRUSTED_MAX)
          return xfr_ext_reject(domain, "more than 4096 ECS trusted resolvers in the ECS_TRUSTED records");
        if (standby->bind_ecs_trusted_resolvers_parsed) {   /* (the list changed: a parsed copy from before would be stale) */
          free(standby->bind_ecs_trusted_resolvers_parsed);
          standby->bind_ecs_trusted_resolvers_parsed = NULL;
        }
        continue;
      } else if (type == DNS_TYPE_KARIDNS_SOA_SET) {
        /* B8t-2 (v3): the opening SOA is the frame, not zone data; n apex SOA RRs follow in the body, each in a 65406 wrapper.  It
         * must come right after the opening SOA of a full transfer. */
        standby->count--;
        session->ext_records++;
        if (rec->generic_len != 3 || !rec->generic_data || (rec->generic_data[0] & 1) == 0 || session->soa_set ||
            session->soa_count != 1 || standby->count != 1 || standby->records[0].type_code != 6 ||
            standby->records[0].rdata_count < 7) {
          return xfr_ext_reject(domain, "a SOA_SET that is malformed, repeated or not right after the opening SOA");
        }
        uint32_t nbody = ((uint32_t)rec->generic_data[1] << 8) | rec->generic_data[2];
        if (nbody == 0 || nbody > KARIDNS_SOA_SET_MAX) return xfr_ext_reject(domain, "a SOA_SET that announces no apex SOA RR, or more than 4096");
        session->soa_set = true;
        session->soa_set_expected = nbody;
        session->frame_valid = true;
        session->frame_refresh = parse_ttl_value(standby->records[0].rdata[3]);
        session->frame_retry = parse_ttl_value(standby->records[0].rdata[4]);
        session->frame_expire = parse_ttl_value(standby->records[0].rdata[5]);
        standby->count = 0; /* the frame SOA is not stored */
        continue;
      } else if (type == DNS_TYPE_KARIDNS_SETTINGS) {
        /* B8t-2 (v3): the settings of the primary for this zone.  Kept as text in the session (not in the transfer's arena, which an IXFR rebuilds); the caller parses them with the
         * restricted parser once the transfer is complete.  Only for a stream that was negotiated as version 3. */
        standby->count--;
        session->ext_records++;
        if (session->ext_version >= 3 && !session->has_settings && rec->generic_data && rec->generic_len > 0 &&
            rec->generic_len <= KARIDNS_SETTINGS_MAX) {
          memcpy(session->settings_text, rec->generic_data, rec->generic_len);
          session->settings_text[rec->generic_len] = '\0';
          session->settings_len = rec->generic_len;
          session->has_settings = true;
        } else if (session->has_settings || session->ext_version < 3) {
          syslog(LOG_WARNING, "[AXFR] zone '%s': ignoring a SETTINGS record (%s)", domain,
                 session->has_settings ? "a second one" : "the stream was not negotiated as version 3");
        } else {
          syslog(LOG_WARNING, "[AXFR] zone '%s': ignoring a SETTINGS record of %zu octets (empty or longer than %u)", domain,
                 (size_t)rec->generic_len, KARIDNS_SETTINGS_MAX);
        }
        continue;
      } else if (type == DNS_TYPE_KARIDNS_TINYDNS_LOCDEF) {
        standby->count--;
        session->ext_records++;
        standby->is_tinydns_format = true;
        (void)unpack_tinydns_loc_rdata(rec->generic_data, rec->generic_len, &standby->locations, &standby->location_count, &session->locdef_cap);
        if (standby->location_count > XFR_TAGDEF_MAX)   /* F-60: the limit the zone image keeps to (the tinydns data parser's) */
          return xfr_ext_reject(domain, "more than 4096 TINYDNS_LOCDEF records");
        continue;
      } else if (type == DNS_TYPE_KARIDNS_TINYDNS_WRAP) {
        /* The wrapper of wrap_tinydns_wire(): a 21-octet header (the original TYPE, CLASS, TTL, the tinydns location, time stamp and flags, the
         * RDLENGTH) and the RDATA of the original RR, which a primary writes in at most 4096 octets of wire format (wrap_tinydns_record(),
         * wrap_tinydns_image_rr()).  A wrapper that is cut, longer than its header says, or whose RR does not parse refuses the transfer and
         * the zone keeps its copy, as any other malformed RR of a transfer does (RFC 5936 section 2.2: the AXFR response is the zone's RRs).  It
         * was stored before as a record of the original type with no RDATA, which the zone then served (or a lint of the zone could not read). */
        session->ext_wrapped++;
        if (!rec->generic_data || rec->generic_len < 21)
          return xfr_ext_reject(domain, "a TINYDNS_WRAP record shorter than its 21-octet header");
        const uint8_t *w = rec->generic_data;
        uint16_t orig_type = (uint16_t)((w[0] << 8) | w[1]);
        uint16_t orig_class = (uint16_t)((w[2] << 8) | w[3]);
        uint32_t orig_ttl = ((uint32_t)w[4] << 24) | ((uint32_t)w[5] << 16) | ((uint32_t)w[6] << 8) | w[7];
        char loc[2] = { (char)w[8], (char)w[9] };
        uint64_t ttd = 0;
        for (int b = 0; b < 8; b++) {
          ttd = (ttd << 8) | w[10 + b];
        }
        uint8_t flags = w[18];
        uint16_t orig_rdlen = (uint16_t)((w[19] << 8) | w[20]);
        if (21 + (size_t)orig_rdlen != rec->generic_len)
          return xfr_ext_reject(domain, "a TINYDNS_WRAP record whose RDATA length does not match its header");
        /* the RR again in wire format: the owner (presentation text, \. and \DDD: written back as labels, case kept, RFC 4343), the fixed
         * fields, the RDATA.  The RDATA may point into the owner (wrap_tinydns_wire() compressed it against a buffer that starts with it). */
        uint8_t fake_wire[4096];
        long nw = rec->name ? write_uncompressed_name_ext(fake_wire, 0, sizeof(fake_wire) - 100, rec->name, false) : -1;
        if (nw <= 0 || (size_t)nw + 10 + orig_rdlen > sizeof(fake_wire)) {
          syslog(LOG_WARNING, "[AXFR] zone '%s': rejecting transfer: the TINYDNS_WRAP record of '%s' (type %u) has %s", domain,
                 rec->name ? rec->name : "", (unsigned)orig_type, nw <= 0 ? "an owner name that cannot be written" : "more than 4096 octets of wire format");
          return -1;
        }
        size_t fake_len = (size_t)nw;
        fake_wire[fake_len++] = (orig_type >> 8) & 0xFF;
        fake_wire[fake_len++] = orig_type & 0xFF;
        fake_wire[fake_len++] = (orig_class >> 8) & 0xFF;
        fake_wire[fake_len++] = orig_class & 0xFF;
        fake_wire[fake_len++] = (orig_ttl >> 24) & 0xFF;
        fake_wire[fake_len++] = (orig_ttl >> 16) & 0xFF;
        fake_wire[fake_len++] = (orig_ttl >> 8) & 0xFF;
        fake_wire[fake_len++] = orig_ttl & 0xFF;
        fake_wire[fake_len++] = (orig_rdlen >> 8) & 0xFF;
        fake_wire[fake_len++] = orig_rdlen & 0xFF;
        if (orig_rdlen > 0) memcpy(&fake_wire[fake_len], &w[21], orig_rdlen);
        fake_len += orig_rdlen;
        size_t fake_off = 0;
        uint16_t parsed_t;
        dns_record_t unwrapped;
        memset(&unwrapped, 0, sizeof(unwrapped));
        if (parse_resource_record_flat(fake_wire, fake_len, &fake_off, standby, &unwrapped, &parsed_t) != 0 || fake_off != fake_len) {
          syslog(LOG_WARNING, "[AXFR] zone '%s': rejecting transfer: the RR of type %u in the TINYDNS_WRAP record of '%s' cannot be parsed",
                 domain, (unsigned)orig_type, rec->name ? rec->name : "");
          return -1;
        }
        *rec = unwrapped;
        type = parsed_t;
        if (parsed_t == 6) wrapped_soa = true;
        rec->tinydns_loc[0] = loc[0];
        rec->tinydns_loc[1] = loc[1];
        rec->tinydns_ttd = ttd;
        rec->tinydns_ttl_countdown = (flags & 1) ? true : false;
        /* B8t-2: a version 3 stream wraps an apex SOA RR also when it has no tinydns attribute (tags only, or none) */
        if (loc[0] != 0 || loc[1] != 0 || ttd != 0 || (flags & 1)) standby->is_tinydns_format = true;
      }
    }

    /* S-I1: RFC 1035 §5.2 ("all RRs in the file should have the same class") and RFC 5936 §2.2.1 (QCLASS is the class of
     * the zone requested): the zone is asked for in class IN and every RR of the answer is zone data of that class.  A
     * record of another class is not this zone's data and the transfer is refused, as the database install path does
     * (an Extended AXFR class 65302 record was taken above; a TINYDNS_WRAP's RR carries its original class). */
    if (rec->class_val != 1) {
      syslog(LOG_WARNING, "[AXFR] zone '%s': rejecting transfer: record '%s' type %u of class %u (the zone is class IN)",
             domain, rec->name ? rec->name : "", (unsigned)type, (unsigned)rec->class_val);
      return -1;
    }
    /* RFC 1034 §4.2 / RFC 5936 §2.2: ゾーンは apex とその下のデータ。ゾーン外の RR は
     * 1件で転送全体を捨てず、格納せずに読み飛ばす (BIND も同様に無視する)。
     * SOA は転送の始まりと終わりを示すので、ゾーン外の SOA はプロトコル違反として拒否する。*/
    if (!domain_name_is_at_or_below(rec->name, domain)) {
      const char *owner = rec->name ? rec->name : "";
      if (type == 6) {
        syslog(LOG_WARNING, "[AXFR] zone '%s': rejecting transfer: SOA with out-of-zone owner '%s'",
               domain, owner);
        return -1;
      }
      standby->count--;
      if (session->out_of_zone_skipped++ < 10) {
        syslog(LOG_WARNING, "[AXFR] zone '%s': ignoring out-of-zone record '%s' type %u in transfer",
               domain, owner, (unsigned)type);
      }
      continue;
    }
    {
      /* debug 10: one line per record of the zone */
      const int rcat = LOGC_XFER_IN;
      if (logev_wanted(rcat, 10)) {
        char rn[DNS_NAME_TEXT_SIZE];
        logev_name_text(rec->name ? rec->name : "", rn, sizeof(rn));
        logev_post(rcat, 10, NULL, 0, "[AXFR] zone '%s': record %s type %u ttl %u (%s)", domain, rn, (unsigned)type, rec->ttl_value,
                   session->is_ixfr && session->is_deleting ? "IXFR deletion" : session->is_ixfr && session->soa_count >= 2 ? "IXFR addition" : "taken");
      }
    }
    if (session->has_current_loc_tag && session->current_loc_tag[0] != '\0') {
      rec->bind_location_tag = arena_strdup(standby, session->current_loc_tag);
      if (!rec->bind_location_tag) return xfr_ext_reject(domain, "out of memory for the tag of a record");
    }
    if (session->has_current_ecs_tag && session->current_ecs_tag[0] != '\0') {
      rec->ecs_subnet_tag = arena_strdup(standby, session->current_ecs_tag);
      if (!rec->ecs_subnet_tag) return xfr_ext_reject(domain, "out of memory for the tag of a record");
    }
    if (type == 6 && wrapped_soa && session->soa_set) {
      /* B8t-2 (v3): an apex SOA RR of the zone (with its attributes), not the frame */
      uint32_t body_serial = rec->rdata_count >= 7 && rec->rdata[2] ? (uint32_t)strtoul(rec->rdata[2], NULL, 10) : 0;
      if (!domain_names_match_ci(rec->name, domain) || rec->rdata_count < 7 || body_serial != session->initial_soa_serial ||
          ++session->soa_set_seen > session->soa_set_expected) {
        return xfr_ext_reject(domain, "an apex SOA RR of the body that is not at the apex, has another serial than the frame, or is more than SOA_SET announced");
      }
      continue;
    }
    /* a SOA is read through its RDATA fields: a TINYDNS_WRAP around a SOA that cannot be decoded leaves none (found by fuzz_xfr_packet) */
    if (type == 6 && (!rec->rdata || rec->rdata_count < 3 || !rec->rdata[2]))
      return xfr_ext_reject(domain, "a SOA whose RDATA cannot be decoded");
    if (type == 6) {
      session->soa_count++;
      uint32_t current_serial = strtoul(rec->rdata[2], NULL, 10);
      if (session->soa_count == 1) {
        snprintf(session->initial_soa_name, sizeof(session->initial_soa_name), "%s", rec->name);  /* I4: DNS_NAME_TEXT_SIZE */
        session->initial_soa_serial = current_serial;
        if (session->is_ixfr && ancount == 1 &&
            current_serial == session->client_serial) {
          session->is_finished = true;
          standby->count = 0;
          return 0;
        }

        /* (0.7 round 3, P1-B: the first AXFR after a primary -> secondary change is not compared: our serial is the old primary's, the masters' is another lineage, smaller or equal
         * included.  RFC 1982 compares serials of one zone's history only; BIND's retransfer takes the whole zone whatever its serial the same way) */
        const bool any = session->take_any_serial && !session->is_ixfr;
        if (!any && (session->client_has_version || session->client_serial != 0)) {   /* X-1: a version at serial 0 is compared too (RFC 1982 §3.2) */
          if (current_serial == session->client_serial && !(session->take_same_serial && !session->is_ixfr)) {
            session->is_finished = true;
            standby->count = 0;
            return 0;
          }
          if (!serial_is_newer(current_serial, session->client_serial) && current_serial != session->client_serial) {   /* (equal: only with take_same_serial, above) */
            /* the primary is behind us (RFC 1982): not a transfer to accept.  A refresh from several primaries goes on to the next one
             * (BIND zone.c refresh_callback(): "serial number received from primary < ours", quiet with multi-master); the caller
             * that sets session->eff logs it that way, the others (the database loader's stream) keep the warning. */
            session->serial_behind = true;
            if (!session->eff)
              syslog(LOG_WARNING,
                     "[AXFR] Rejecting transfer for zone '%s': received serial %u is not newer "
                     "than current serial %u (possible rollback or spoofed master)",
                     domain, current_serial, session->client_serial);
            return -1;
          }
        }
      } else if (session->soa_count == 2 && session->is_ixfr) {
        /* I1, RFC 1995 §4: an incremental response "begins with two SOA RRs, the server's current SOA followed by the
         * SOA of the client's version which is about to be replaced"; the first deleted RR of each difference sequence is
         * the older SOA.  A first sequence that does not start from our serial is not a history of our version: give the
         * IXFR up (the caller asks for an AXFR). */
        if (current_serial != session->client_serial) {
          syslog(LOG_WARNING, "[AXFR] zone '%s': rejecting IXFR: the first difference sequence starts at serial %u, not at "
                 "our serial %u (RFC 1995 §4); asking for a full transfer", domain, current_serial, session->client_serial);
          session->ixfr_bad_sequence = true;
          return -1;
        }
        /* the IXFR is applied to the version we serve now: rebuild its builder from the published image (S5 B-2) */
        if (thaw_zone_arena(active, standby) != 0) {
          syslog(LOG_ERR, "[AXFR] zone '%s': cannot rebuild the current version of the zone to apply the IXFR", domain);
          return -1;
        }
        session->loc_tagdef_cap = session->ecs_tagdef_cap = 0;   /* I3: the thawed tag arrays are exactly their count */
        session->trusted_cap = session->locdef_cap = 0;
        session->is_deleting = true;
      } else if (session->is_ixfr && session->is_deleting) {
        /* the newer SOA that starts the added RRs of this sequence: the next sequence must start from its serial */
        session->is_deleting = false;
        session->ixfr_expected_serial = current_serial;
        for (size_t k = 0; k < standby->count - 1; k++) {
          if (standby->records[k].type_code == 6 &&
              domain_names_match_ci(standby->records[k].name, domain)) {
            const dns_record_t old = standby->records[k];
            const int next = old.next_record;      /* (the same name: the record keeps its place in the chain, ixfr_delete_record()) */
            standby->records[k] = standby->records[standby->count - 1];
            standby->records[k].next_record = next;
            standby->count--;
            /* a second copy of the old SOA (a zone of 0.7) goes too: it would stay with the old serial */
            if (!compare_records(&old, &standby->records[k], true) && ixfr_delete_equal(standby, &session->ixfr_same, &old) < 0) {
              syslog(LOG_ERR, "[AXFR] zone '%s': out of memory applying the IXFR (%zu records)", domain, standby->count);
              return -1;
            }
            break;
          }
        }
      } else if (session->is_ixfr && !session->is_deleting) {
        if (current_serial == session->initial_soa_serial && session->ixfr_expected_serial == session->initial_soa_serial) {
          session->is_finished = true;
          standby->count--;
          if (i != ancount - 1) trailing = true;          /* RFC 1995 §4: the last SOA ends the response; nothing follows it (see the AXFR case below) */
        } else if (current_serial != session->ixfr_expected_serial) {
          /* I1, RFC 1995 §4: "the differential sequences are the history of changes ... ordered oldest first newest last":
           * a deletion sequence must start where the previous one ended */
          syslog(LOG_WARNING, "[AXFR] zone '%s': rejecting IXFR: a difference sequence starts at serial %u, but the previous one "
                 "ended at serial %u (RFC 1995 §4); asking for a full transfer", domain, current_serial, session->ixfr_expected_serial);
          session->ixfr_bad_sequence = true;
          return -1;
        } else {
          session->is_deleting = true;
          standby->count--;
        }
      } else {
        if (domain_names_match_ci(session->initial_soa_name, rec->name) &&
            session->initial_soa_serial == current_serial) {
          if (session->soa_set && session->soa_set_seen != session->soa_set_expected)
            return xfr_ext_reject(domain, "the transfer ends before all the apex SOA RRs SOA_SET announced");
          session->is_finished = true;
          standby->count--;
          /* RFC 5936 §2.2: the final SOA is the last RR of the transfer; a primary that goes on in the same message is not sending
           * the zone it announced (BIND xfrin.c: DNS_R_EXTRADATA).  The database loader's stream is held to it too: it reports the reason */
          if (i != ancount - 1) trailing = true;
        }
      }
    } else {
      if (session->soa_count == 1 && session->is_ixfr)
        session->is_ixfr = false;
      if (session->is_ixfr && session->is_deleting) {
        standby->count--;                                /* (rec stays in its slot, behind the zone) */
        const int dr = ixfr_delete_equal(standby, &session->ixfr_same, rec);
        if (dr < 0) {
          syslog(LOG_ERR, "[AXFR] zone '%s': out of memory applying the IXFR (%zu records)", domain, standby->count);
          return -1;
        }
        if (dr == 0 && session->ixfr_missing++ == 0) {
          session->ixfr_missing_type = type;
          snprintf(session->ixfr_missing_name, sizeof(session->ixfr_missing_name), "%s", rec->name);
        }
        if (dr == 0 && session->ixfr_missing_axfr) {
          char tn[32];
          syslog(LOG_WARNING, "[AXFR] zone '%s': the IXFR deletes a record that the zone does not have (%s %s); asking for a full transfer (ixfr-missing-record axfr)",
                 domain, rec->name, format_type_name(type, tn, sizeof(tn)));
          session->ixfr_bad_sequence = true;
          return -1;
        }
      } else if (session->is_ixfr) {
        ixfr_index_add(standby, standby->count - 1);
      }
    }
  }
  /* judged after the loop: a message whose later RRs are malformed (ANCOUNT too large) is a malformed message, not one with records after the SOA */
  if (trailing) {
    session->trailing_rrs = true;
    return xfr_ext_reject(domain, "records after the final SOA");
  }
  if (session->is_finished && session->ixfr_missing) {
    char tn[32];
    syslog(LOG_WARNING, "[AXFR] zone '%s': the IXFR from serial %u to %u deletes %u record(s) that the zone does not have, the first is %s %s; they are passed over and the rest is applied",
           domain, session->client_serial, session->initial_soa_serial, session->ixfr_missing, session->ixfr_missing_name,
           format_type_name(session->ixfr_missing_type, tn, sizeof(tn)));
  }
  return 0;
}

/* RFC 7314 §4: 転送・更新確認の結果から expire タイマーの期限 (絶対時刻) を決める。
 *   - ゾーンを転送した (transferred): EXPIRE があればその値で、無ければ SOA EXPIRE で初期化
 *   - 最新だった (IXFR で serial 一致): EXPIRE があれば現在のタイマーとの大きい方。
 *     無ければ従来どおり SOA EXPIRE で数え直す (EXPIRE 非対応のプライマリ)
 *   いずれも SOA EXPIRE を上限とする。戻り値 0 は「last_successful_transfer + SOA EXPIRE」。 */
time_t xfr_expire_deadline(bool transferred, bool has_expire, uint32_t expire_opt,
                                       uint32_t soa_expire, time_t cur_deadline, time_t now) {
  if (!has_expire) return 0;
  uint32_t v = (soa_expire > 0 && expire_opt > soa_expire) ? soa_expire : expire_opt;
  time_t deadline = now + (time_t)v;
  if (!transferred && cur_deadline > deadline) deadline = cur_deadline;
  if (soa_expire > 0 && deadline > now + (time_t)soa_expire) deadline = now + (time_t)soa_expire;
  return deadline;
}

/* 組み上がったゾーン (builder) を新しい版として公開する。AXFR/IXFR の受信 (handle_axfr_event) と、
 * 取り込み側が同じ手順を使う (ずれないようにここに 1 つだけ置く)。
 * 手順: 配列の縮小 -> build_zone_index(RRset の TTL をそろえる) -> zone_image_freeze -> 作り手の解放 -> 新しい版 ->
 *       グルーの追跡と応答キャッシュ (設定とスナップショットは読み取り区間の中で読む) -> compute_ixfr_diff -> zone_publish。
 * 呼ぶ側の約束:
 *   - entry->writer_lock を持って呼ぶ (呼んだ後も持ったまま。解放は呼ぶ側)。(R11: 送信中の転送は自分の版を xfr_refs で押さえているので待たない)
 *   - 書けない RR は zone_drop_unencodable_logged() で呼ぶ前に除いておく (SOA の取り出しがその後に要るため呼ぶ側に置く)。
 *   - serial / refresh / retry / expire / next_check / expire_at / last_successful_transfer と、統計 (observatory)、
 *     notify_request_send() は呼ぶ側が行う。
 * 戻り値 0: builder の image は公開した版に移り (builder に残るのはレコード等の解放済みの殻)、entry の公開が済んでいる。
 * 戻り値 -1: 何も公開していない (ログ済み。what は "after %s" に入る)。image はここで解放しないので builder に残る。
 * どちらの場合も builder は呼ぶ側が zone_arena_destroy() する (二重に呼んでも安全)。*/
/* batch 7: max-records, max-records-per-type, max-types-per-name (and max-zone-ttl of a primary zone) apply to a zone that arrives by transfer or
 * from a database as they do to a zone file (BIND: xfrin.c fails on DNS_R_TOOMANYRECORDS; it does not look at max-records for a file).  The transfer calls it before it records
 * the new serial and timers of the zone, so a refused zone leaves the old version, its serial and its refresh schedule as they were (the primary is
 * asked again at the retry interval).  0 = within the limits, -1 = refused (logged) or out of memory. */
int zone_limits_gate(zone_db_entry_t *entry, zone_arena_t *builder, const char *what) {
  zone_limits_t lim;
  rcu_aux_read_lock();
  server_config_t *lim_cfg = acquire_config_snapshot();
  zone_limits_effective(lim_cfg, zone_entry_config(lim_cfg, entry), zone_vname(entry), &lim);
  release_config_snapshot(lim_cfg);
  rcu_aux_read_unlock();
  if (!lim.max_records && !lim.max_per_type && !lim.max_types_per_name && !lim.max_zone_ttl) return 0;
  if ((lim.max_per_type || lim.max_types_per_name) && build_zone_index(builder, true) != 0) {
    syslog(LOG_ERR, "[Zone] (zone.load.memory) Memory allocation failed while checking the limits of '%s' after %s", entry->domain, what);
    return -1;
  }
  char lim_err[320];
  if (zone_arena_check_limits(builder, &lim, lim_err, sizeof(lim_err)) < 0) {
    syslog(LOG_ERR, "[Zone] (zone.load.limit) zone '%s' not installed after %s: %s", entry->domain, what, lim_err);
    return -1;
  }
  return 0;
}

/* The same limits on a zone image (0.7 M3: a zone of the database arrives as an image, not as a builder): zone_image_check_limits() with what zone_limits_effective() says for the zone (server,
 * view and zone options).  0 = within the limits, -1 = refused (logged) or out of memory. */
static int limits_gate_image(const server_config_t *cfg, const zone_config_t *zcfg, const char *view_name, const char *domain, const zone_image_t *img, const char *what) {
  zone_limits_t lim;
  zone_limits_effective(cfg, zcfg, view_name, &lim);
  if (!lim.max_records && !lim.max_per_type && !lim.max_types_per_name && !lim.max_zone_ttl) return 0;
  char lim_err[320];
  const int lr = zone_image_check_limits(img, &lim, lim_err, sizeof(lim_err));
  if (lr != 0) {
    syslog(LOG_ERR, "[Zone] (zone.load.limit) zone '%s' not installed after %s: %s", domain, what, lim_err);
    return lr;                                   /* -1 refused, -2 out of memory (a caller may try again later) */
  }
  return 0;
}

int zone_limits_gate_image(zone_db_entry_t *entry, const zone_image_t *img, const char *what) {
  rcu_aux_read_lock();
  server_config_t *cfg = acquire_config_snapshot();
  int rc = limits_gate_image(cfg, zone_entry_config(cfg, entry), zone_vname(entry), entry->domain, img, what);
  release_config_snapshot(cfg);
  rcu_aux_read_unlock();
  return rc;
}

/* the same for a zone that has no entry (a body that goes to the store alone): the settings of the zone are the interned block `shared` (NULL: none), the zone a primary of the database */
int zone_limits_gate_settings(const char *view_name, const char *domain, zone_ext_shared_t *shared, const zone_image_t *img, const char *what) {
  zone_config_t zc;
  memset(&zc, 0, sizeof(zc));
  zc.domain = (char *)domain;
  zc.type = (char *)"master";
  zc.ext = shared ? &shared->ext : NULL;
  rcu_aux_read_lock();
  server_config_t *cfg = acquire_config_snapshot();
  int rc = limits_gate_image(cfg, &zc, view_name, domain, img, what);
  release_config_snapshot(cfg);
  rcu_aux_read_unlock();
  return rc;
}

int zone_install_builder(zone_db_entry_t *entry, zone_arena_t *builder, const char *what, bool keep_prev) {
  zone_version_t *cur_active = atomic_load_explicit(&entry->rcu.active, memory_order_acquire);

  zone_arena_shrink_records(builder);
  if (build_zone_index(builder, true) != 0) {
    syslog(LOG_ERR, "[Zone] (zone.load.memory) Memory allocation failed while building index after %s for '%s'", what, entry->domain);
    return -1;
  }
  if (zone_limits_gate(entry, builder, what) != 0) return -1;

  /* S5 B-1: 応答を作る側が読むイメージ。公開の直前に 1 回だけ作る。作れなければ索引を作れなかったときと同じく捨てる */
  char refused[400];
  builder->image = zone_image_freeze_why(builder, entry->domain, refused, sizeof(refused));
  if (!builder->image) {
    if (refused[0]) syslog(LOG_ERR, "[Zone] (zone.load.parse) zone '%s' not installed after %s: %s", entry->domain, what, refused);
    else syslog(LOG_ERR, "[Zone] (zone.load.memory) Failed to build the zone image after %s for '%s'", what, entry->domain);
    return -1;
  }
  zone_arena_free_builder(builder);
  zone_version_t *standby = zone_version_new(builder);
  if (!standby) {
    syslog(LOG_ERR, "[Zone] (zone.load.memory) Out of memory publishing the zone after %s for '%s'", what, entry->domain);
    return -1;
  }
  zone_install_version(entry, standby, cur_active, keep_prev);
  return 0;
}

/* The second half of zone_install_builder(), for a version that is made already (the builder's image frozen, or an image the store read, S2): the sibling glue, the
 * response cache flag, the IXFR difference against `cur_active` (NULL: none, the first version of an entry) and the publication.  entry->writer_lock is held; the
 * version is the zone's from here (it cannot fail). */
void zone_install_version(zone_db_entry_t *entry, zone_version_t *standby, const zone_version_t *cur_active, bool keep_prev) {
  // 設定は制御スレッドが並行して入れ替えるので、読み取り区間の中で読む
  rcu_aux_read_lock();
  zone_db_snapshot_t *cur_snap = acquire_zone_snapshot();
  server_config_t *active_cfg_prelink = acquire_config_snapshot();
  const zone_config_t *zcfg = zone_entry_config(active_cfg_prelink, entry);
  additional_from_auth_t policy = (zcfg && zext(zcfg)->additional_from_auth_specified)
                                      ? zext(zcfg)->additional_from_auth
                                      : (active_cfg_prelink ? active_cfg_prelink->additional_from_auth : ADDITIONAL_AUTH_YES);
  zone_glue_track_build(standby, entry->domain, snapshot_find_view(cur_snap, zone_vname(entry)), policy);
  build_zone_response_cache(standby, active_cfg_prelink, entry);
  int64_t keep_secs = -1;           /* karictl rollback: a database install keeps the version it replaces for the zone's rollback-window */
  if (keep_prev) {
    zone_veff_t veff;
    zone_vopts_effective(active_cfg_prelink, zcfg, zone_vname(entry), &veff);
    keep_secs = veff.rollback_window;
  }
  release_config_snapshot(active_cfg_prelink);
  rcu_aux_read_unlock();

  if (cur_active) compute_ixfr_diff(entry, cur_active, standby);
  zone_publish_ex(entry, standby, keep_secs);
}

/* 0.8 B3: what a refresh says about the server where the zone begins: the primary has heard of it so long ago as its EXPIRE option (RFC 7314) lacks of the SOA EXPIRE; without the option it is that server.
 * For the version that is served the latest word counts, also one of before the start; a new version brings its own.  By the monotonic clock, from before the question: a clock that is set changes nothing.
 * With the writer lock, and before the other times of the entry are those of this refresh */
static void xfr_confirm(zone_db_entry_t *entry, const axfr_session_t *session, uint32_t soa_expire, bool same_version) {
  zone_x_t *const x = zone_x_need(entry);
  if (!x) return;
  const uint32_t gone = session->has_expire && session->expire < soa_expire ? soa_expire - session->expire : 0;
  const ctl_when_t now = ctl_when(session->asked_ms ? session->asked_ms : dns_mono_ms(), gone < CTL_AGE_MAX ? gone : CTL_AGE_MAX);
  atomic_store_explicit(&x->xfr_confirmed, same_version ? ctl_when_later(zone_confirmed(entry, dns_mono_ms(), time(NULL)), now) : now, memory_order_release);
}

/* The primary says the zone is up to date (an IXFR answered with the one SOA of our serial, or a SOA query with the same serial): the
 * refresh timer and the expire timer start again (RFC 1034 §4.3.5, RFC 7314 §4 for the EXPIRE option).  The timers are held to the
 * limits of the zone first (BIND zone_xfrdone(): the up-to-date answer clamps them too).  entry->writer_lock is held. */
static void xfr_note_uptodate(zone_db_entry_t *entry, const axfr_session_t *session) {
  if (session->eff) {
    uint32_t r = 0, t = 0, x = 0;
    xfr_clamp_timers(session->eff, atomic_load_explicit(&entry->refresh, memory_order_relaxed),
                     atomic_load_explicit(&entry->retry, memory_order_relaxed),
                     atomic_load_explicit(&entry->expire, memory_order_relaxed), &r, &t, &x);
    atomic_store_explicit(&entry->refresh, r, memory_order_release);
    atomic_store_explicit(&entry->retry, t, memory_order_release);
    atomic_store_explicit(&entry->expire, x, memory_order_release);
  }
  xfr_confirm(entry, session, entry->expire, true);
  time_t now = time(NULL);
  atomic_store_explicit(&entry->next_check, now + entry->refresh, memory_order_release);
  atomic_store_explicit(&entry->expire_at,
                        xfr_expire_deadline(false, session->has_expire, session->expire, entry->expire, zone_expire_deadline(entry), now),
                        memory_order_release);
  atomic_store_explicit(&entry->last_successful_transfer, now, memory_order_release);
}

int handle_axfr_event(peer_conn_t *conn, zone_db_entry_t *entry,
                      tcp_stream_ctx_t *stream_ctx, axfr_session_t *session,
                      tsig_key_t *tsig_key,
                      const uint8_t *req_mac, size_t req_mac_len) {
  uint8_t *msg;
  uint16_t msg_len;

  zone_arena_t tmp_arena;
  memset(&tmp_arena, 0, sizeof(tmp_arena));
  zone_arena_init(&tmp_arena);

  /* 転送の間ずっと読み取り区間の外で使う。このゾーンの arena を入れ替えるのは
   * この転送 (is_transferring で1本に限る) と制御スレッドの Pass 2 prelink だけで、
   * Pass 2 は転送中のゾーンを飛ばすので、この arena は転送の完了まで再利用されない。*/
  zone_version_t *active = atomic_load_explicit(&entry->rcu.active, memory_order_acquire);
  int ret_code = -1;

  uint8_t prior_mac[64];
  size_t prior_mac_len = 0;
  if (req_mac && req_mac_len > 0 && req_mac_len <= sizeof(prior_mac)) {
    memcpy(prior_mac, req_mac, req_mac_len);
    prior_mac_len = req_mac_len;
  }
  bool is_subsequent = false;
  bool first_msg = true;
  uint8_t *unsigned_msgs = NULL;
  size_t unsigned_msgs_len = 0;
  size_t unsigned_msgs_cap = 0;
  unsigned unsigned_run = 0;     /* I2: unsigned messages since the last signed one (RFC 8945 §5.3.1: at most 99) */
  uint64_t total_bytes = 0;      /* I2: octets of the messages read so far (session->max_bytes) */
  unsigned nmsgs = 0;            /* messages taken (the debug 3 line of each) */

  uint32_t cur_rcvtimeo = 0;  /* max-transfer-time-in / max-transfer-idle-in: the SO_RCVTIMEO now set (0 = none set by this loop) */
  stream_ctx->read_deadline = session->deadline;   /* read_dns_tcp_message() checks it between the recv() calls of one message too */
  while (1) {
    if (session->deadline || session->idle_secs) {
      bool expired = false;
      uint32_t budget = xfr_read_budget(time(NULL), session->deadline, session->idle_secs, &expired);
      if (expired) {
        syslog(LOG_ERR, "[AXFR] (xfr.limit) zone '%s': giving up the transfer: it took longer than max-transfer-time-in", entry->domain);
        if (unsigned_msgs) free(unsigned_msgs);
        zone_arena_destroy(&tmp_arena);
        return -1;
      }
      if (budget != cur_rcvtimeo && budget > 0) {
        peer_timeout(conn, budget, false);
        cur_rcvtimeo = budget;
      }
    }
    int ret = peer_read(conn, stream_ctx, &msg, &msg_len);
    if (ret < 0 || ret == 0) {
      if (session->deadline && time(NULL) >= session->deadline)   /* gave up inside a message: the primary was still sending */
        syslog(LOG_ERR, "[AXFR] (xfr.limit) zone '%s': giving up the transfer: it took longer than max-transfer-time-in", entry->domain);
      else if (session->idle_secs && ret == 0) /* the read timed out (SO_RCVTIMEO): read_dns_tcp_message() reports EAGAIN as 0 */
        syslog(LOG_ERR, "[AXFR] (xfr.limit) zone '%s': giving up the transfer: no data for %u seconds (max-transfer-idle-in / max-transfer-time-in)",
               entry->domain, cur_rcvtimeo);
      if (unsigned_msgs) free(unsigned_msgs);
      zone_arena_destroy(&tmp_arena);
      return -1;
    }
    total_bytes += msg_len;
    if (session->max_bytes && total_bytes > session->max_bytes) {
      syslog(LOG_ERR, "[AXFR] (xfr.limit) zone '%s': rejecting transfer: more than %llu bytes received (max-zone-bytes)", entry->domain,
             (unsigned long long)session->max_bytes);
      if (unsigned_msgs) free(unsigned_msgs);
      zone_arena_destroy(&tmp_arena);
      return -1;
    }
    int hdr = xfr_check_response_header(msg, msg_len, session, entry->domain);
    if (hdr != 0) {
      if (hdr > 0 && tsig_key && !is_subsequent) {
        /* エラー応答の TSIG を調べてログに出す (RFC 8945 §5.3.2: プライマリが要求の TSIG を
         * 受け付けなかったときは MAC の無い TSIG で Error に BADKEY/BADSIG を入れて返す) */
        uint8_t err_mac[64];
        size_t err_mac_len = 0;
        int tv = tsig_verify_packet(msg, msg_len, tsig_key, prior_mac_len > 0 ? prior_mac : NULL, prior_mac_len,
                                    NULL, 0, false, err_mac, &err_mac_len);
        if (tv == 16 || tv == 17)
          syslog(LOG_WARNING, "[AXFR] (xfr.tsig) zone '%s': the primary rejected our TSIG key '%s' (%s)", entry->domain,
                 tsig_key->name ? tsig_key->name : "", dns_tsig_error_name((uint16_t)tv));
        else if (tv != 0)
          syslog(LOG_WARNING, "[AXFR] (xfr.tsig) zone '%s': the error response is not signed with key '%s'", entry->domain,
                 tsig_key->name ? tsig_key->name : "");
      }
      if (unsigned_msgs) free(unsigned_msgs);
      zone_arena_destroy(&tmp_arena);
      return -1;
    }
    if (tsig_key) {
      bool has_tsig = packet_has_tsig(msg, msg_len);
      if (!has_tsig) {
        if (!is_subsequent) {
          syslog(LOG_ERR, "[AXFR] (xfr.tsig) First message missing TSIG");
          if (unsigned_msgs) free(unsigned_msgs);
          zone_arena_destroy(&tmp_arena);
          return -1;
        }
        if (++unsigned_run > XFR_TSIG_UNSIGNED_MAX) {
          /* I2, RFC 8945 §5.3.1: "MUST accept up to 99 intermediary messages without a TSIG"; a primary that signs less
           * often is not verifiable, "it SHOULD assume the connection has been hijacked, and it SHOULD close the connection" */
          syslog(LOG_ERR, "[AXFR] (xfr.tsig) zone '%s': rejecting transfer: more than %u messages in a row without a TSIG (RFC 8945 §5.3.1)",
                 entry->domain, XFR_TSIG_UNSIGNED_MAX);
          if (unsigned_msgs) free(unsigned_msgs);
          zone_arena_destroy(&tmp_arena);
          return -1;
        }
        if (msg_len > 0) {
          if (unsigned_msgs_len + msg_len > unsigned_msgs_cap) {
            size_t new_cap = unsigned_msgs_cap == 0 ? 65536 : unsigned_msgs_cap * 2;
            while (new_cap < unsigned_msgs_len + msg_len) new_cap *= 2;
            uint8_t *new_buf = realloc(unsigned_msgs, new_cap);
            if (!new_buf) {
              if (unsigned_msgs) free(unsigned_msgs);
              zone_arena_destroy(&tmp_arena);
              return -1;
            }
            unsigned_msgs = new_buf;
            unsigned_msgs_cap = new_cap;
          }
          if (unsigned_msgs && msg) {
            memcpy(unsigned_msgs + unsigned_msgs_len, msg, msg_len);
            unsigned_msgs_len += msg_len;
          }
        }
      } else {
        uint8_t current_mac[64];
        size_t current_mac_len = 0;
        if (tsig_verify_packet(msg, msg_len, tsig_key,
                               prior_mac_len > 0 ? prior_mac : NULL, prior_mac_len,
                               unsigned_msgs_len > 0 ? unsigned_msgs : NULL, unsigned_msgs_len,
                               is_subsequent,
                               current_mac, &current_mac_len) != 0) {
          syslog(LOG_ERR, "[AXFR] (xfr.tsig) TSIG failed");
          if (unsigned_msgs) free(unsigned_msgs);
          zone_arena_destroy(&tmp_arena);
          return -1;
        }
        unsigned_msgs_len = 0;
        unsigned_run = 0;
        if (current_mac_len > 0 && current_mac_len <= sizeof(prior_mac)) {
          memcpy(prior_mac, current_mac, current_mac_len);
          prior_mac_len = current_mac_len;
          is_subsequent = true;
        }
      }
    }
    if (parse_xfr_packet(msg, msg_len, &tmp_arena, active, session,
                         entry->domain) != 0) {
      if (unsigned_msgs) free(unsigned_msgs);
      zone_arena_destroy(&tmp_arena);
      return -1;
    }
    nmsgs++;
    if (logev_wanted(LOGC_XFER_IN, 3))
      logev_post(LOGC_XFER_IN, 3, NULL, 0, "[AXFR] zone '%s': message %u: %u octets, %u answer RR(s), %s, %zu record(s) held%s", entry->domain, nmsgs,
               (unsigned)msg_len, msg_len >= DNS_HEADER_SIZE ? (unsigned)((msg[6] << 8) | msg[7]) : 0u,
               !tsig_key ? "no TSIG" : packet_has_tsig(msg, msg_len) ? "TSIG verified" : "unsigned (TSIG on a later message)", tmp_arena.count,
               session->is_finished ? ", final SOA seen" : "");
    if (session->max_records && (uint64_t)tmp_arena.count > session->max_records) {
      /* I2: the zone being built (after an IXFR's deletions were applied) has more RRs than the zone may have */
      syslog(LOG_ERR, "[AXFR] (xfr.limit) zone '%s': rejecting transfer: more than %llu records (max-zone-records)", entry->domain,
             (unsigned long long)session->max_records);
      if (unsigned_msgs) free(unsigned_msgs);
      zone_arena_destroy(&tmp_arena);
      return -1;
    }
    /* B8t-2: version 3 was asked for and a standard transfer came back: the primary may speak version 2 only (or no extension at
     * all).  Stop before anything is installed; the caller asks again with version 2 (xfr_ext_*), so that a secondary upgraded before
     * its primary keeps the tags and tinydns attributes. */
    if (first_msg && session->ext_probe && !session->is_extended_mode) {
      session->no_ext_answer = true;
      if (unsigned_msgs) free(unsigned_msgs);
      zone_arena_destroy(&tmp_arena);
      return -1;
    }
    first_msg = false;
    if (session->is_finished) {
      if (tsig_key && unsigned_msgs_len > 0) {
        syslog(LOG_ERR, "[AXFR] (xfr.tsig) Final message unsigned or intermediate TSIG missing");
        if (unsigned_msgs) free(unsigned_msgs);
        zone_arena_destroy(&tmp_arena);
        return -1;
      }
      peer_done(conn);                     /* (the zone may be large, and its write to the store can take minutes) */
      if (unsigned_msgs) { free(unsigned_msgs); unsigned_msgs = NULL; }
      if (tmp_arena.count > 0) {
        uint32_t serial = 0, refresh = 0, retry = 0, expire = 0;
        bool has_soa = false;
        /* S5 B-2: an RR that cannot be written in wire format is dropped with a warning and the rest is applied
         * (the same as a zone file; the published image holds only RRs that can be served) */
        zone_drop_unencodable_logged(&tmp_arena, entry->domain, "the zone transfer");
        if (session->frame_valid) {
          /* B8t-2 (v3, several or restricted apex SOA RRs): the zone-wide values are the frame's (the reference SOA) */
          serial = session->initial_soa_serial;
          refresh = session->frame_refresh;
          retry = session->frame_retry;
          expire = session->frame_expire;
          has_soa = true;
        }
        for (size_t k = 0; !has_soa && k < tmp_arena.count; k++) {
          if (tmp_arena.records[k].type_code == 6 &&
              domain_names_match_ci(tmp_arena.records[k].name, entry->domain) &&
              tmp_arena.records[k].rdata_count >= 7) {

            serial = strtoul(tmp_arena.records[k].rdata[2], NULL, 10);
            refresh = parse_ttl_value(tmp_arena.records[k].rdata[3]);
            retry = parse_ttl_value(tmp_arena.records[k].rdata[4]);
            expire = parse_ttl_value(tmp_arena.records[k].rdata[5]);
            has_soa = true;
            break;
          }
        }
        /* RFC 5936 §2.2: the transfer opens and closes with the SOA of the zone, so the zone has its SOA at the apex.  A transfer that
         * ends without one (the SOA RR is below the apex) is not a zone: the serial and the timers would stay stale (BIND does
         * not load a transferred zone that has no SOA at its origin) */
        if (!has_soa) {
          syslog(LOG_ERR, "[AXFR] zone '%s': rejecting transfer: no SOA at the apex of the zone", entry->domain);
          if (unsigned_msgs) free(unsigned_msgs);
          zone_arena_destroy(&tmp_arena);
          return -1;
        }

        logev_post(LOGC_XFER_IN, 2, NULL, 0, "[AXFR] zone '%s': %s complete: %u message(s), %llu octets, %zu record(s), serial %u; installing", entry->domain,
                   session->is_ixfr ? "IXFR" : "AXFR", nmsgs, (unsigned long long)total_bytes, tmp_arena.count, serial);
        /* batch 7: a zone over max-records & co. is refused here, before the serial and the timers of the zone are replaced (zone_limits_gate()) */
        if (zone_limits_gate(entry, &tmp_arena, "XFR") != 0) {
          if (unsigned_msgs) free(unsigned_msgs);
          zone_arena_destroy(&tmp_arena);
          return -1;
        }

        /* B8t-2: the settings of the primary (v3), kept past the install; a v3 transfer without them clears the earlier ones */
        char *rx_text = NULL;
        size_t rx_len = 0;
        bool rx_apply = session->is_extended_mode && session->ext_version >= 3;
        if (rx_apply && session->has_settings) {
          rx_text = malloc(session->settings_len + 1);
          if (rx_text) {
            memcpy(rx_text, session->settings_text, session->settings_len);
            rx_text[session->settings_len] = '\0';
            rx_len = session->settings_len;
          }
        }
        /* (R11: an outbound transfer of this zone that runs meanwhile goes on with the version it pinned; the swap does not wait for it) */
        pthread_mutex_lock(&entry->writer_lock);
        /* BIND zone_xfrdone(): refresh and retry are held to [min-*-time, max-*-time], expire to [refresh + retry, 24 weeks] */
        if (has_soa && session->eff) xfr_clamp_timers(session->eff, refresh, retry, expire, &refresh, &retry, &expire);
        /* the serial and the timers come with the new version and are put back when it is not installed (like the database load,
         * dns_db_install.c): a failed install leaves the zone as it was, the primary is asked again at the retry interval */
        const uint32_t old_serial = entry->serial, old_refresh = entry->refresh, old_retry = entry->retry, old_expire = entry->expire;
        const time_t old_next_check = atomic_load_explicit(&entry->next_check, memory_order_relaxed);
        const time_t old_expire_at = atomic_load_explicit(&entry->expire_at, memory_order_relaxed);
        const time_t old_last_ok = atomic_load_explicit(&entry->last_successful_transfer, memory_order_relaxed);
        if (has_soa) {
          time_t now = time(NULL);
          entry->serial = serial;
          entry->refresh = refresh;
          entry->retry = retry;
          entry->expire = expire;
          atomic_store_explicit(&entry->next_check, now + entry->refresh, memory_order_release);
          atomic_store_explicit(&entry->expire_at,
                                xfr_expire_deadline(true, session->has_expire, session->expire, expire, 0, now),
                                memory_order_release);
          atomic_store_explicit(&entry->last_successful_transfer, now, memory_order_release);
        }

        /* S5 B-2: the received zone (tmp_arena) is the builder; only its image is published (S5 B-3: as a new version) */
        /* the settings are in force while the data is installed (the glue and the response cache of the new version read them); when the
         * data is refused the previous settings are put back */
        zone_ext_shared_t *rx_prev = NULL;
        if (rx_apply) atomic_store_explicit(&entry->data_follows, true, memory_order_seq_cst);
        if (rx_apply) rx_prev = zone_rx_settings_apply_locked(entry, zone_rx_settings_parse(entry->domain, rx_text, rx_len));
        if (zone_install_builder(entry, &tmp_arena, "XFR", false) != 0) {
          if (rx_apply) zone_ext_shared_unref(zone_rx_settings_apply_locked(entry, rx_prev));
          atomic_store_explicit(&entry->data_follows, false, memory_order_release);
          entry->serial = old_serial;
          entry->refresh = old_refresh;
          entry->retry = old_retry;
          entry->expire = old_expire;
          atomic_store_explicit(&entry->next_check, old_next_check, memory_order_release);
          atomic_store_explicit(&entry->expire_at, old_expire_at, memory_order_release);
          atomic_store_explicit(&entry->last_successful_transfer, old_last_ok, memory_order_release);
          pthread_mutex_unlock(&entry->writer_lock);
          if (unsigned_msgs) free(unsigned_msgs);
          zone_arena_destroy(&tmp_arena);
          free(rx_text);
          return -1;
        }
        xfr_confirm(entry, session, entry->expire, false);
        atomic_store_explicit(&entry->data_follows, false, memory_order_release);
        entry->xfr_origin = XFR_ORIGIN_XFR;            /* 0.7: a transferred version; a restore never replaces it */
        pthread_mutex_unlock(&entry->writer_lock);
        zone_ext_shared_unref(rx_prev);
        free(rx_text);
        {
          zone_x_t *ax = zone_x(entry);
          if (ax) atomic_store_explicit(&ax->xfr_axfr_once, false, memory_order_relaxed);
          if (ax) atomic_store_explicit(&ax->xfr_take_any_serial, false, memory_order_relaxed);   /* (P1-B: the masters' version is in: their serials are compared from here, RFC 1982) */
        }

        {
          zone_x_t *ox = zone_x_need(entry);       /* (a transfer is not the hot path: a zone that had no extension gets one) */
          if (ox) {
            if (session->is_ixfr) atomic_fetch_add_explicit(&ox->obs.ixfr_success, 1, memory_order_relaxed);
            else atomic_fetch_add_explicit(&ox->obs.axfr_success, 1, memory_order_relaxed);
            atomic_store_explicit(&ox->obs.last_transfer_time, (uint64_t)time(NULL), memory_order_relaxed);
          }
        }

        // RFC 1996 §4.6: 自分もプライマリとして下流へ通知する (送信と再送は制御スレッド)
        notify_request_send(entry);
        ret_code = 1;
      } else {
        pthread_mutex_lock(&entry->writer_lock);
        xfr_note_uptodate(entry, session);
        pthread_mutex_unlock(&entry->writer_lock);
        ret_code = 2;
      }
      break;
    }
  }

  if (unsigned_msgs) free(unsigned_msgs);
  zone_arena_destroy(&tmp_arena);

  // Hook for catalog zone processing
  // zcfg は設定の中を指し、catalog_process_membership() の最後まで使われるので区間で守る。
  // この区間の中で rcu_writer_wait_until_safe() を呼ぶ経路は無い (カタログの差分更新は
  // rebuild_zone_db_snapshot() の構築と公開だけで、解放は GC スレッドが待つ)。
  rcu_aux_read_lock();
  server_config_t *cfg = acquire_config_snapshot();
  const zone_config_t *zcfg = zone_entry_config(cfg, entry);
  if (zcfg && zcfg->is_catalog) {
      catalog_process_membership(entry, zcfg, zone_vname(entry));
  }
  release_config_snapshot(cfg);
  rcu_aux_read_unlock();
  return ret_code;
}

/* 転送要求 (AXFR、serial が 0 でなければ IXFR) を TCP の長さ前置き付きで buf に組み立てる。
 * IXFR の Authority にはクライアントの版の SOA (RFC 1995 §3)、OPT には長さ 0 の EXPIRE (RFC 7314 §4。request-expire no なら付けない) と
 * Extended AXFR を付け、鍵があれば署名する (req_mac に要求の MAC)。soa_query なら AXFR/IXFR ではなく SOA の問い合わせ
 * (request-ixfr no: BIND の "SOA before AXFR")。pe (NULL 可) は相手の server 文 (edns no / edns-udp-size / edns-version / request-nsid)。
 * 戻り値は全体の長さ、失敗は 0。 */
static size_t build_xfr_request(uint8_t *buf, size_t cap, const char *domain, uint32_t serial, uint16_t id, uint8_t ext_ver,
                                bool request_expire, bool soa_query, tsig_key_t *tsig_key, uint8_t *req_mac, size_t *req_mac_len, const xfr_primary_t *pe) {
  uint8_t *hdr = &buf[2];
  size_t len = 2;
  bool ixfr = serial != 0 && !soa_query;
  if (cap < 2 + DNS_HEADER_SIZE + UDP_DEFAULT_MAX_RES_LEN) return 0;
  memset(hdr, 0, DNS_HEADER_SIZE);
  hdr[0] = id >> 8;
  hdr[1] = id & 0xFF;
  hdr[5] = 0x01;
  hdr[9] = ixfr ? 0x01 : 0x00;
  len += DNS_HEADER_SIZE;
  long w = write_uncompressed_name(buf, len, cap - UDP_DEFAULT_MAX_RES_LEN, domain);
  if (w <= 0) return 0;
  len += (size_t)w;
  buf[len++] = 0x00;
  buf[len++] = soa_query ? 6 : (ixfr ? 251 : 252);
  buf[len++] = 0x00;
  buf[len++] = 1;
  if (ixfr) {
    /* 所有者名は QNAME への圧縮ポインタ、MNAME と RNAME は root、SERIAL の後は 0 */
    static const uint8_t soa_head[] = {0xC0, 0x0C, 0x00, 6, 0x00, 1, 0, 0, 0, 0, 0x00, 22, 0, 0};
    memcpy(&buf[len], soa_head, sizeof(soa_head));
    len += sizeof(soa_head);
    buf[len++] = serial >> 24;
    buf[len++] = (serial >> 16) & 0xFF;
    buf[len++] = (serial >> 8) & 0xFF;
    buf[len++] = serial & 0xFF;
    memset(&buf[len], 0, 16);
    len += 16;
  }
  uint32_t domain_hash = calc_fnv1a_str(domain);
  /* the `server` statement of the primary (batch 5): edns no leaves the OPT out; request-nsid, edns-udp-size and edns-version shape it */
  bool want_nsid = pe && !pe->no_edns && pe->request_nsid;
  bool explicit_opt = pe && !pe->no_edns && (pe->request_nsid || pe->edns_udp_size || pe->edns_version);
  uint16_t udp_size = pe && pe->edns_udp_size ? pe->edns_udp_size : 4096;
  uint16_t rdlen = (uint16_t)((request_expire ? 4 : 0) + (ext_ver ? 9 : 0) + (want_nsid ? 4 : 0));
  *req_mac_len = 0;
  if (rdlen > 0 || explicit_opt) {
    /* the root owner name, TYPE OPT, the UDP size (4096 unless edns-udp-size), no extended RCODE, the EDNS version (0 unless edns-version), no flags */
    const uint8_t opt_head[] = {0, 0x00, 41, (uint8_t)(udp_size >> 8), (uint8_t)(udp_size & 0xFF), 0, pe ? pe->edns_version : 0, 0, 0};
    memcpy(&buf[len], opt_head, sizeof(opt_head));
    len += sizeof(opt_head);
    buf[len++] = (uint8_t)(rdlen >> 8);
    buf[len++] = (uint8_t)(rdlen & 0xFF);
    if (want_nsid) {   /* RFC 5001 §2.1: an empty NSID option asks the server for its identifier */
      static const uint8_t nsid_opt[] = {0x00, 0x03, 0x00, 0x00};
      memcpy(&buf[len], nsid_opt, sizeof(nsid_opt));
      len += sizeof(nsid_opt);
    }
    if (request_expire) {
      static const uint8_t expire_opt[] = {0x00, EDNS_OPTION_EXPIRE, 0x00, 0x00};
      memcpy(&buf[len], expire_opt, sizeof(expire_opt));
      len += sizeof(expire_opt);
    }
    if (ext_ver) {
      const uint8_t ext_opt[] = {(EDNS_OPTION_KARIDNS_EXT >> 8) & 0xFF, EDNS_OPTION_KARIDNS_EXT & 0xFF, 0x00, 0x05, ext_ver,
                                 (domain_hash >> 24) & 0xFF, (domain_hash >> 16) & 0xFF, (domain_hash >> 8) & 0xFF, domain_hash & 0xFF};
      memcpy(&buf[len], ext_opt, sizeof(ext_opt));
      len += sizeof(ext_opt);
    }
    hdr[11] = 1;
  }
  if (tsig_key) {
    size_t p_len = len - 2;
    if (tsig_sign_packet(hdr, &p_len, cap - 2, tsig_key, 0, req_mac, req_mac_len, NULL, 0, false) != 0)
      return 0;
    len = p_len + 2;
  }
  buf[0] = (uint8_t)((len - 2) >> 8);
  buf[1] = (uint8_t)((len - 2) & 0xFF);
  return len;
}

static int xfr_port(const xfr_primary_t *p) { return p->port > 0 ? p->port : 53; }

static void xfr_note_failure(axfr_bg_ctx_t *ctx, const xfr_primary_t *p, const char *why, bool unreachable) {
  const ptrdiff_t i = p - ctx->prim;
  ctx->fail_why[i] = why;
  ctx->fail_unreachable[i] = unreachable;
  ctx->fail_tls[i] = false;
}

/* The same when it is a matter of TLS: for `zonestatus` of this zone, and one line a minute for all zones of the primary */
static void xfr_note_tls(axfr_bg_ctx_t *ctx, const xfr_primary_t *p, const peer_fail_t *no) {
  char at[INET6_ADDRSTRLEN + 16];
  snprintf(at, sizeof(at), "%s port %d", p->ip, xfr_port(p));
  xfr_note_failure(ctx, p, no->text, false);
  ctx->fail_tls[p - ctx->prim] = true;
  zone_x_t *const x = ctx->entry ? zone_x_need(ctx->entry) : NULL;
  if (x) atomic_store_explicit(&x->tls_why, no->text, memory_order_relaxed);
  peer_tls_refused(true, ctx->domain, at, p->via.tls, no);
}
/* What peer_end_text() says, behind the handshake: it has no more than the text */
static void xfr_note_tls_end(axfr_bg_ctx_t *ctx, const xfr_primary_t *p, const char *text) { xfr_note_tls(ctx, p, &(peer_fail_t){ .why = PEER_NO_TLS, .text = text }); }

/* After the refresh (0.7.1): one error line with every primary when all of them failed.  When another primary answered (or is asked later: the
 * transfer quota), a primary that could not be reached is no fault of the zone: it was said at info.  Another failure of such a primary (a transfer
 * that broke off, a refused request) is a warning. */
#define XFR_FAILURES_NAMED 8
static void xfr_log_failures(const axfr_bg_ctx_t *ctx, const xfr_run_t *run) {
  if (run->failed == 0) return;
  int tls = 0;
  for (int i = 0; i < ctx->nprim; i++) tls += ctx->fail_why[i] != NULL && ctx->fail_tls[i];
  if (tls == run->failed) return;          /* (said for all zones of the primary together: xfr_note_tls()) */
  if (run->failed == ctx->nprim) {
    char list[700];
    size_t o = 0;
    list[0] = '\0';
    for (int i = 0; i < ctx->nprim && i < XFR_FAILURES_NAMED; i++) {
      const int n = snprintf(list + o, sizeof(list) - o, "%s%s port %d (%s)", i ? ", " : "", ctx->prim[i].ip, xfr_port(&ctx->prim[i]), ctx->fail_why[i]);
      if (n < 0 || (size_t)n >= sizeof(list) - o) break;
      o += (size_t)n;
    }
    if (ctx->nprim > XFR_FAILURES_NAMED) snprintf(list + o, sizeof(list) - o, " and %d more", ctx->nprim - XFR_FAILURES_NAMED);
    syslog(LOG_ERR, "[AXFR] (xfr.failed) Failed to transfer zone %s from %s", ctx->domain, list);
    return;
  }
  for (int i = 0; i < ctx->nprim; i++)
    if (ctx->fail_why[i] && !ctx->fail_unreachable[i] && !ctx->fail_tls[i])
      syslog(LOG_WARNING, "[AXFR] (xfr.failed) Failed to transfer zone %s from %s port %d (%s)", ctx->domain, ctx->prim[i].ip, xfr_port(&ctx->prim[i]), ctx->fail_why[i]);
}

/* The connection to a primary, from the local address of the primary (primaries source), else of transfer-source: the connect broker binds
 * it (port 0) before connect().  NULL = no connection (logged); *later: karidns-tls has no place for it now, which is no failure. */
static peer_conn_t *xfr_connect(axfr_bg_ctx_t *ctx, const xfr_primary_t *p, const struct sockaddr_storage *master_addr, bool *later) {
  tcp_sockopts_t o = ctx->tcp_opts;
  if (p->has_src) {
    o.has_src = 1;
    memcpy(o.src, p->src, sizeof(o.src));
  }
  peer_fail_t no;
  if (ctx->gen != peer_conf_gen()) {       /* (a reload since: this primary may have a `tls` now, or another key) */
    ctx->outdated = *later = true;
    return NULL;
  }
  peer_conn_t *const conn = peer_open(&p->via, master_addr, &o, PEER_FOR_TRANSFER, &no);
  *later = false;
  if (conn) {
    (void)strlcpy(ctx->over, peer_over(conn, &ctx->over_check), sizeof(ctx->over));
    peer_timeout(conn, 30, true);
    return conn;
  }
  if (no.why == PEER_LATER) {
    *later = true;
    logev_post(LOGC_XFER_IN, 1, NULL, 0, "[AXFR] zone %s: primary %s port %d (tls '%s') is asked later: %s", ctx->domain, p->ip, xfr_port(p), p->via.tls, no.text);
    return NULL;
  }
  if (no.why == PEER_UNREACHABLE)
    syslog(LOG_INFO, "[AXFR] Failed to connect to %s port %d for zone %s%s", p->ip, xfr_port(p), ctx->domain, p->has_src ? " (from the configured transfer source address)" : "");
  if (no.why == PEER_NO_TLS) xfr_note_tls(ctx, p, &no);
  else xfr_note_failure(ctx, p, no.text, no.why == PEER_UNREACHABLE);
  return NULL;
}

/* The serial of the one apex SOA in the answer section of a SOA response (RFC 1035 §4.1.3).  false = not a usable SOA answer. */
static bool xfr_soa_answer_serial(const uint8_t *m, size_t len, uint16_t id, const char *zone, uint32_t *serial) {
  if (len < DNS_HEADER_SIZE || (((uint16_t)m[0] << 8) | m[1]) != id || (m[2] & 0x80) == 0 || ((m[2] >> 3) & 0x0F) != 0 || (m[3] & 0x0F) != 0)
    return false;
  uint16_t qd = (uint16_t)((m[4] << 8) | m[5]), an = (uint16_t)((m[6] << 8) | m[7]);
  size_t off = DNS_HEADER_SIZE;
  /* the answer is to our question: one question, the zone, type SOA, class IN (RFC 1035 §4.1.2, the same check as for any response) */
  char qname[DNS_NAME_TEXT_SIZE];
  size_t qnext;
  if (qd != 1 || expand_wire_name_to_buffer(m, len, off, &qnext, qname, sizeof(qname)) <= 0 || qnext + 4 > len ||
      !domain_names_match_ci(qname, zone) || (((uint16_t)m[qnext] << 8) | m[qnext + 1]) != 6 || (((uint16_t)m[qnext + 2] << 8) | m[qnext + 3]) != 1)
    return false;
  for (uint16_t i = 0; i < qd; i++) {
    size_t next;
    if (skip_wire_name(m, len, off, &next) != 0 || next + 4 > len) return false;
    off = next + 4;
  }
  bool found = false;
  uint32_t s = 0;
  for (uint16_t i = 0; i < an; i++) {
    size_t next;
    if (skip_wire_name(m, len, off, &next) != 0 || next + 10 > len) return false;
    uint16_t type = (uint16_t)((m[next] << 8) | m[next + 1]);
    uint16_t cls = (uint16_t)((m[next + 2] << 8) | m[next + 3]);
    uint16_t rdlen = (uint16_t)((m[next + 8] << 8) | m[next + 9]);
    size_t rd = next + 10;
    if (rd + rdlen > len) return false;
    if (type == 6 && cls == 1) {
      size_t o1, o2;
      char owner[DNS_NAME_TEXT_SIZE];
      size_t onext;
      /* the SOA is the zone's own (not that of another name the primary happened to put in the answer) */
      if (expand_wire_name_to_buffer(m, len, off, &onext, owner, sizeof(owner)) <= 0 || !domain_names_match_ci(owner, zone)) return false;
      if (found || skip_wire_name(m, len, rd, &o1) != 0 || skip_wire_name(m, len, o1, &o2) != 0 || o2 + 4 > rd + rdlen) return false;
      s = ((uint32_t)m[o2] << 24) | ((uint32_t)m[o2 + 1] << 16) | ((uint32_t)m[o2 + 2] << 8) | m[o2 + 3];
      found = true;
    }
    off = rd + rdlen;
  }
  if (found) *serial = s;
  return found;
}

/* request-ixfr no (BIND 9.20: "IXFR disabled, requesting SOA before AXFR"): ask for the SOA of the zone first, over its own TCP connection,
 * and transfer only when the primary's serial is newer than ours.  Returns XFR_R_UPTODATE (same serial: the timers are restarted, with the
 * EXPIRE option of the answer), XFR_R_BEHIND, XFR_R_TRANSFERRED (= newer: transfer now) or XFR_R_FAILED. */
static int xfr_soa_probe(axfr_bg_ctx_t *ctx, const xfr_primary_t *p, const struct sockaddr_storage *master_addr, tsig_key_t *tsig_key,
                         uint32_t our_serial, axfr_session_t *session) {
  bool later;
  peer_conn_t *const conn = xfr_connect(ctx, p, master_addr, &later);
  if (!conn) return later ? XFR_R_DEFERRED : XFR_R_FAILED;
  session->asked_ms = dns_mono_ms();
  int result = XFR_R_FAILED;
  tcp_stream_ctx_t *sctx = calloc(1, sizeof(tcp_stream_ctx_t));
  uint8_t req[2048], req_mac[64], *msg = NULL;
  size_t req_mac_len = 0;
  uint16_t id = (uint16_t)(arc4random() & 0xFFFF), msg_len = 0;
  size_t req_len = sctx ? build_xfr_request(req, sizeof(req), ctx->domain, 0, id, 0, ctx_request_expire(ctx, p), true, tsig_key, req_mac, &req_mac_len, p) : 0;
  if (req_len == 0 || !peer_send(conn, req, req_len)) {
    syslog(LOG_INFO, "[AXFR] zone %s: cannot send the SOA query to %s port %d", ctx->domain, p->ip, xfr_port(p));
    xfr_note_failure(ctx, p, "cannot send the SOA query", true);
  } else if (peer_read(conn, sctx, &msg, &msg_len) <= 0) {
    const char *const tls = peer_end_text(conn);
    syslog(LOG_INFO, "[AXFR] zone %s: no answer to the SOA query from %s port %d", ctx->domain, p->ip, xfr_port(p));
    if (tls) xfr_note_tls_end(ctx, p, tls);
    else xfr_note_failure(ctx, p, "no answer to the SOA query", true);
  } else {
    uint32_t theirs = 0;
    bool signed_ok = true;
    if (tsig_key) {
      uint8_t mac[64];
      size_t mac_len = 0;
      signed_ok = tsig_verify_packet(msg, msg_len, tsig_key, req_mac_len > 0 ? req_mac : NULL, req_mac_len, NULL, 0, false, mac, &mac_len) == 0;
      if (!signed_ok) syslog(LOG_ERR, "[AXFR] (xfr.tsig) zone %s: the SOA answer of %s is not signed correctly with key '%s'", ctx->domain, p->ip, tsig_key->name);
    }
    if (signed_ok && !xfr_soa_answer_serial(msg, msg_len, id, ctx->domain, &theirs)) {
      syslog(LOG_ERR, "[AXFR] zone %s: %s did not answer the SOA query with a SOA record", ctx->domain, p->ip);
    } else if (signed_ok) {
      if (msg_len >= DNS_HEADER_SIZE && ((msg[10] << 8) | msg[11]) > 0) {
        edns_info_t edns = {0};
        uint16_t qd = (uint16_t)((msg[4] << 8) | msg[5]), an = (uint16_t)((msg[6] << 8) | msg[7]), ns = (uint16_t)((msg[8] << 8) | msg[9]),
                 ar = (uint16_t)((msg[10] << 8) | msg[11]);
        if (parse_edns_opt(msg, msg_len, qd, an, ns, ar, &edns) == 0 && edns.has_expire_value) {
          session->has_expire = true;
          session->expire = edns.expire_value;
        }
      }
      session->initial_soa_serial = theirs;
      if (theirs == our_serial) result = XFR_R_UPTODATE;
      else if (xfr_serial_behind(our_serial, theirs)) result = XFR_R_BEHIND;
      else result = XFR_R_TRANSFERRED;
    }
  }
  free(sctx);
  peer_close(conn);
  return result;
}

/* 1回の転送: 接続し、要求を送り、応答を処理する。戻り値は handle_axfr_event() と同じ
 * (1 = 転送した、2 = 最新、-1 = 失敗。エラー応答なら session->rcode にその RCODE)。 */
static int xfr_attempt(axfr_bg_ctx_t *ctx, const xfr_primary_t *p, const struct sockaddr_storage *master_addr, uint8_t ext_ver,
                       bool ext_probe, tsig_key_t *tsig_key, uint32_t ixfr_serial, axfr_session_t *session) {
  uint32_t active_serial = ctx->entry ? ctx->entry->serial : 0;
  memset(session, 0, sizeof(*session));
  session->asked_ms = dns_mono_ms();
  session->query_id = (uint16_t)(arc4random() & 0xFFFF);
  session->query_type = ixfr_serial ? 251 : 252;
  session->is_ixfr = ixfr_serial != 0;
  /* AXFR に切り替えたときも、手元より古い版は受け取らない (parse_xfr_packet() のロールバック検査) */
  session->client_serial = active_serial;
  if (ctx->entry) {   /* X-1: a version that is served (not the empty one before the first publication, nor none) is compared even at serial 0 */
    const zone_version_t *cur = atomic_load_explicit(&ctx->entry->rcu.active, memory_order_acquire);
    session->client_has_version = cur && cur != &zone_version_empty;
  }
  session->take_same_serial = ixfr_serial == 0 && ctx->entry && atomic_load_explicit(&zone_xr(ctx->entry)->xfr_axfr_once, memory_order_relaxed);
  session->take_any_serial = ixfr_serial == 0 && ctx->entry && atomic_load_explicit(&zone_xr(ctx->entry)->xfr_take_any_serial, memory_order_relaxed);
  session->max_records = ctx->max_records;         /* I2: the limits of the zone (max-zone-records / max-zone-bytes) */
  session->max_bytes = ctx->max_bytes;
  session->ixfr_missing_axfr = ctx_ixfr_missing_axfr(ctx, p);
  session->eff = ctx->has_eff ? &ctx->eff : NULL;                        /* batch 4: the timers are held to min/max-refresh/retry-time */
  session->idle_secs = ctx->has_eff ? ctx->eff.xfer_idle_in : 0;      /* max-transfer-idle-in (0 = no limit) */
  session->deadline = ctx->has_eff && ctx->eff.xfer_time_in ? time(NULL) + (time_t)ctx->eff.xfer_time_in : 0; /* max-transfer-time-in */

  peer_conn_t *const conn = xfr_connect(ctx, p, master_addr, &session->deferred);
  if (!conn) return -1;
  tcp_stream_ctx_t *stream_ctx = calloc(1, sizeof(tcp_stream_ctx_t));
  if (!stream_ctx) {
    peer_close(conn);
    syslog(LOG_ERR, "[AXFR] Failed to allocate memory for stream_ctx");
    return -1;
  }
  uint8_t axfr_req[2048];
  uint8_t req_mac[64];
  size_t req_mac_len = 0;
  int axfr_res = -1;
  session->ext_probe = ext_probe;
  size_t req_len = build_xfr_request(axfr_req, sizeof(axfr_req), ctx->domain, ixfr_serial, session->query_id, ext_ver,
                                     ctx_request_expire(ctx, p), false, tsig_key, req_mac, &req_mac_len, p);
  if (req_len == 0) {
    syslog(LOG_ERR, "[AXFR] Failed to build%s request for zone %s", tsig_key ? " TSIG-signed" : "", ctx->domain);
  } else if (peer_send(conn, axfr_req, req_len)) {
    // handle_axfr_event() は writer_lock を持ったまま読み取り区間に入るので、先にスロットを確保する
    rcu_aux_thread_pin();
    axfr_res = handle_axfr_event(conn, ctx->entry, stream_ctx, session, tsig_key,
                                 req_mac_len > 0 ? req_mac : NULL, req_mac_len);
    rcu_aux_thread_unpin();
    if (axfr_res < 0 && peer_end_text(conn)) xfr_note_tls_end(ctx, p, peer_end_text(conn));      /* (our certificate, say: with TLS 1.3 a primary refuses it behind the handshake) */
  } else {
    syslog(LOG_INFO, "[AXFR] Failed to send request for zone %s to %s port %d", ctx->domain, p->ip, xfr_port(p));
    xfr_note_failure(ctx, p, "cannot send the request", true);
  }
  free(stream_ctx);
  peer_close(conn);
  return axfr_res;
}

uint8_t xfr_ext_effective(uint8_t state, time_t set_at, time_t now) {
  if ((state == XFR_EXT_STANDARD || state == XFR_EXT_V2) && now - set_at > XFR_EXT_REPROBE_SECS) return XFR_EXT_UNKNOWN;
  return state;
}

uint8_t xfr_ext_request_version(uint8_t state) { return state == XFR_EXT_V2 ? 2 : KARIDNS_EXT_VERSION; }

bool xfr_ext_probe(uint8_t state) { return state == XFR_EXT_UNKNOWN || state == XFR_EXT_V3; }

uint8_t xfr_ext_learn(bool answered_extended, uint8_t answered_version) {
  if (!answered_extended) return XFR_EXT_STANDARD;
  return answered_version >= 3 ? XFR_EXT_V3 : XFR_EXT_V2;
}

/* The refresh of one primary: everything the thread did for the single primary before batch 4.  Returns an XFR_R_* code. */
static int xfr_try_primary_with(void *arg, int idx, tsig_key_t *kst) {
  axfr_bg_ctx_t *ctx = (axfr_bg_ctx_t *)arg;
  const xfr_primary_t *p = &ctx->prim[idx];
  /* [H-4] p->has_tsig が真の場合は、p 内に値コピーされた TSIG 情報から
   * kst (呼び出し側のスタック上の tsig_key_t) を組み立てて使用する (config ポインタを参照しない)。*/
  tsig_key_t *tsig_key_ptr = NULL;
  if (p->has_tsig) {
    memset(kst, 0, sizeof(*kst));
    kst->name = (char *)p->tsig_name;
    kst->algorithm = (char *)p->tsig_algorithm;
    kst->secret = NULL; /* 使用しないので NULL 可 */
    memcpy(kst->secret_decoded, p->tsig_secret_decoded, p->tsig_secret_decoded_len);
    kst->secret_decoded_len = p->tsig_secret_decoded_len;
    kst->next = NULL;
    tsig_key_ptr = kst;
  }
  struct sockaddr_storage master_addr;
  memset(&master_addr, 0, sizeof(master_addr));
  if (inet_pton(AF_INET, p->ip, &((struct sockaddr_in *)&master_addr)->sin_addr) == 1) {
    master_addr.ss_family = AF_INET;
    ((struct sockaddr_in *)&master_addr)->sin_port = htons(p->port > 0 ? p->port : 53);
  } else if (inet_pton(AF_INET6, p->ip, &((struct sockaddr_in6 *)&master_addr)->sin6_addr) == 1) {
    master_addr.ss_family = AF_INET6;
    ((struct sockaddr_in6 *)&master_addr)->sin6_port = htons(p->port > 0 ? p->port : 53);
  } else {
    syslog(LOG_ERR, "[AXFR] Invalid master IP address format: '%s'", p->ip);
    return XFR_R_FAILED;
  }
  /* transfers-per-ns (the `transfers` of the primary's server statement replaces it): a primary that already serves that many transfers to us is asked
   * later (BIND queues the zone) */
  uint32_t per_ns = p->per_ns_set ? p->per_ns : ctx->per_ns_limit;
  if (!xfr_ns_acquire(&master_addr, ctx->has_eff ? per_ns : UINT32_MAX)) {
    syslog(LOG_INFO, "[AXFR] zone %s: transfer from %s deferred due to quota (%s %u)", ctx->domain, p->ip, p->per_ns_set ? "transfers of the server statement" : "transfers-per-ns", per_ns);
    return XFR_R_DEFERRED;
  }

  axfr_session_t session;
  memset(&session, 0, sizeof(session));
  session.eff = ctx->has_eff ? &ctx->eff : NULL;   /* the SOA probe's up-to-date answer holds the timers to the limits as well */
  uint32_t active_serial = ctx->entry ? ctx->entry->serial : 0;
  int axfr_res;
  bool probed_newer = false;
  /* 0.7 (secondary store R2): a copy restored without the settings its primary had sent asks for the whole zone once, so the SOA check of request-ixfr no is not made: its
   * "same serial" answer would end the refresh as up to date and the settings would be fetched only when the serial changes (xfr_axfr_once below) */
  /* (round 3, P1-B: so does the first refresh after a primary -> secondary change, whose SOA answer would be compared with the old primary's serial) */
  const bool axfr_once = ctx->entry && (atomic_load_explicit(&zone_xr(ctx->entry)->xfr_axfr_once, memory_order_relaxed) ||
                                        atomic_load_explicit(&zone_xr(ctx->entry)->xfr_take_any_serial, memory_order_relaxed));
  if (!ctx_request_ixfr(ctx, p) && active_serial != 0 && !axfr_once) {
    /* request-ixfr no: SOA first, and the AXFR only when the primary is ahead */
    int pr = xfr_soa_probe(ctx, p, &master_addr, tsig_key_ptr, active_serial, &session);
    logev_post(LOGC_XFER_IN, 1, NULL, 0, "[AXFR] zone %s: request-ixfr no: SOA query to primary %s: %s (theirs %u, ours %u)", ctx->domain, p->ip,
               pr == XFR_R_UPTODATE ? "up to date" : pr == XFR_R_BEHIND ? "the primary is behind" : pr == XFR_R_FAILED ? "failed" : pr == XFR_R_DEFERRED ? "asked later" : "newer, transferring the whole zone",
               session.initial_soa_serial, active_serial);
    if (pr == XFR_R_UPTODATE) {
      pthread_mutex_lock(&ctx->entry->writer_lock);
      xfr_note_uptodate(ctx->entry, &session);
      pthread_mutex_unlock(&ctx->entry->writer_lock);
      xfr_ns_release(&master_addr);
      return XFR_R_UPTODATE;
    }
    if (pr == XFR_R_BEHIND) {
      session.serial_behind = true;
      if (!ctx_multi_master(ctx))
        syslog(LOG_INFO, "[AXFR] zone %s: serial number (%u) received from primary %s < ours (%u)", ctx->domain, session.initial_soa_serial, p->ip,
               active_serial);
      xfr_ns_release(&master_addr);
      return XFR_R_BEHIND;
    }
    if (pr == XFR_R_FAILED || pr == XFR_R_DEFERRED) {
      xfr_ns_release(&master_addr);
      return pr;
    }
    probed_newer = true;
  }
  /* B8t-2: the Extended AXFR version this primary speaks (kept per zone, in memory): ask for version 3 first; when a standard transfer
   * comes back, ask once more with version 2 and remember what the primary did (xfr_ext_*) */
  time_t ext_now = time(NULL);
  uint8_t ext_state = ctx->entry ? xfr_ext_effective(zone_xr(ctx->entry)->xfr_ext_state, zone_xr(ctx->entry)->xfr_ext_set, ext_now) : XFR_EXT_UNKNOWN;
  uint8_t ext_ver = p->no_edns ? 0 : xfr_ext_request_version(ext_state);   /* edns no: no OPT, so no Extended AXFR either */
  uint32_t ixfr_serial = probed_newer ? 0 : active_serial;   /* the SOA said the primary is ahead: the whole zone (request-ixfr no) */
  /* 0.7 (secondary store R2): a copy restored without the settings its primary had sent (they are not persisted) asks for the whole zone once, which brings them again */
  if (axfr_once) ixfr_serial = 0;
  /* (the key's name only, never its secret) */
  logev_post(LOGC_XFER_IN, 1, NULL, 0, "[AXFR] zone %s: asking primary %s#%d (%d of %d) for %s (our serial %u%s), %s%s, Extended AXFR version %u",
             ctx->domain, p->ip, p->port > 0 ? p->port : 53, idx + 1, ctx->nprim, ixfr_serial ? "IXFR" : "AXFR", active_serial,
             ixfr_serial ? "" : active_serial ? ", request-ixfr no" : ", no version yet", p->has_tsig ? "TSIG key " : "no TSIG",
             p->has_tsig ? p->tsig_name : "", (unsigned)ext_ver);
  axfr_res = xfr_attempt(ctx, p, &master_addr, ext_ver, ext_ver && xfr_ext_probe(ext_state), tsig_key_ptr, ixfr_serial, &session);
  if (axfr_res < 0 && session.no_ext_answer) {
    syslog(LOG_DEBUG, "[AXFR] zone %s: %s answered a version 3 request with a standard transfer; asking with version 2", ctx->domain, p->ip);
    ext_ver = 2;
    axfr_res = xfr_attempt(ctx, p, &master_addr, ext_ver, false, tsig_key_ptr, ixfr_serial, &session);
  }
  /* R-19, RFC 1995 §2: IXFR を扱えないプライマリ (FORMERR / NOTIMP) からは AXFR で1回だけ取り直す。
   * I1: 差分列が手元の版から始まらない (または連続しない) IXFR も同じ (RFC 1995 §4、parse_xfr_packet())。
   * ixfr-missing-record axfr: 手元に無いレコードを消す IXFR も同じ */
  if (axfr_res < 0 && ixfr_serial != 0 && (session.rcode == 1 || session.rcode == 4 || session.ixfr_bad_sequence)) {
    syslog(LOG_NOTICE, "[AXFR] zone %s: %s %s, retrying with AXFR", ctx->domain, p->ip,
           !session.ixfr_bad_sequence ? "does not support IXFR" : session.ixfr_missing ? "sent an IXFR that deletes a record we do not have"
           : "sent an IXFR whose difference sequences do not start from our serial");
    axfr_res = xfr_attempt(ctx, p, &master_addr, ext_ver, false, tsig_key_ptr, 0, &session);
  }
  xfr_ns_release(&master_addr);
  if (axfr_res < 0 && session.deferred) return XFR_R_DEFERRED;
  if (axfr_res > 0 && ctx->entry && !p->no_edns) {   /* edns no asked for nothing, so the answer says nothing about the primary */
    uint8_t learned = xfr_ext_learn(session.is_extended_mode, session.ext_version);
    zone_x_t *lx = zone_x_need(ctx->entry);
    if (lx && (learned != lx->xfr_ext_state || ext_state != lx->xfr_ext_state)) {
      if (learned == XFR_EXT_V2)
        syslog(LOG_DEBUG, "[AXFR] zone %s: the primary %s speaks Extended AXFR version 2 only; version 3 is tried again after %d hours",
               ctx->domain, p->ip, XFR_EXT_REPROBE_SECS / 3600);
      lx->xfr_ext_state = learned;
      lx->xfr_ext_set = ext_now;       /* the re-probe time counts from the change */
    }
  }
  if (session.out_of_zone_skipped > 0) {
    syslog(LOG_WARNING, "[AXFR] zone %s: ignored %u out-of-zone record(s) sent by %s", ctx->domain, session.out_of_zone_skipped, p->ip);
  }
  if (axfr_res == 1) {
    syslog(LOG_INFO, "[AXFR] Successfully transferred zone %s from %s%s", ctx->domain, p->ip, ctx->over);
    return XFR_R_TRANSFERRED;
  }
  if (axfr_res == 2) {
    // Zone is up to date. Do not log to avoid spam on short refresh intervals.  (debug 1: say it)
    logev_post(LOGC_XFER_IN, 1, NULL, 0, "[AXFR] zone %s: primary %s has our serial %u: up to date", ctx->domain, p->ip, active_serial);
    return XFR_R_UPTODATE;
  }
  if (session.serial_behind) {
    /* BIND zone.c refresh_callback(): logged unless multi-master; either way the next primary is asked */
    if (!ctx_multi_master(ctx))
      syslog(LOG_INFO, "[AXFR] zone %s: serial number (%u) received from primary %s < ours (%u)", ctx->domain, session.initial_soa_serial, p->ip,
             active_serial);
    return XFR_R_BEHIND;
  }
  if (session.rcode) xfr_note_failure(ctx, p, xfr_rcode_name(session.rcode), false);
  return XFR_R_FAILED;             /* (the reason is said after the refresh: xfr_log_failures()) */
}

/* The copy of the TSIG secret on this thread's stack is wiped on every way out of the refresh */
static int xfr_try_primary(void *arg, int idx) {
  tsig_key_t key;
  int r = xfr_try_primary_with(arg, idx, &key);
  axfr_bg_ctx_t *ctx = (axfr_bg_ctx_t *)arg;
  if ((r == XFR_R_TRANSFERRED || r == XFR_R_UPTODATE) && ctx->entry) {
    const bool tls = ctx->prim[idx].via.way == PEER_TLS;
    zone_x_t *const x = tls ? zone_x_need(ctx->entry) : zone_x(ctx->entry);
    if (x) atomic_store_explicit(&x->tls_checked, tls ? ctx->over_check : 0, memory_order_relaxed);
  }
  if (r != XFR_R_FAILED) xfr_note_failure(ctx, &ctx->prim[idx], NULL, false);
  else if (!ctx->fail_why[idx]) xfr_note_failure(ctx, &ctx->prim[idx], "the transfer did not complete", false);
  OPENSSL_cleanse(&key, sizeof(key));
  return r;
}

#define XFR_LATER_S 10        /* a primary that was put off is asked again after this at the earliest, when others have failed (each of these tries asks them too) */

/* 0.8: every refresh and every incoming transfer has a thread of its own, up to transfers-in of them at once, and with many zones some are always at work: they share XFR_ARENAS arenas that nobody else
 * has (dns_arena_use()).  Measured with 253 zones on 8 CPUs (32 arenas) after 6,200 transfers: 111 to 115 MB in memory, and 201 when each thread had the arena that jemalloc gave it.  Where they cannot
 * be made it is as it was.  The workers of the queries neither allocate nor free anything of these arenas */
#define XFR_ARENAS 2
static unsigned g_xfr_arena[XFR_ARENAS];
static int g_xfr_arenas;
static void xfr_arenas_make(void) {
  while (g_xfr_arenas < XFR_ARENAS && dns_arena_make(&g_xfr_arena[g_xfr_arenas])) g_xfr_arenas++;
}
static void xfr_arena_share(void) {
  static pthread_once_t once = PTHREAD_ONCE_INIT;
  static _Atomic unsigned next;
  pthread_once(&once, xfr_arenas_make);
  if (g_xfr_arenas) (void)dns_arena_use(g_xfr_arena[atomic_fetch_add_explicit(&next, 1, memory_order_relaxed) % (unsigned)g_xfr_arenas]);
}

void *axfr_bg_thread_func(void *arg) {
  dns_thread_name("kd-axfrbg");
  xfr_arena_share();                     /* (before its first allocation) */
  long_work_thread();                    /* 0.8: what is received is built beside the queries (dns_long_work.h) */
  atomic_fetch_add_explicit(&g_xfers_running, 1, memory_order_relaxed);
  axfr_bg_ctx_t *ctx = (axfr_bg_ctx_t *)arg;
  zone_db_snapshot_t *bg_snap = ctx->snap;
  /* the primaries in order (BIND refresh_callback(): the next one is asked after a failure, an up-to-date answer or a primary that is behind;
   * a transfer ends the refresh) */
  xfr_run_t run;
  const time_t attempt_at = time(NULL);
  const int64_t asked_ms = dns_mono_ms();            /* (before the question: what the primary says is true for this moment at least) */
  if (ctx->entry && zone_x(ctx->entry)) atomic_store_explicit(&zone_x(ctx->entry)->tls_why, NULL, memory_order_relaxed);
  xfr_run_primaries(ctx->nprim, xfr_try_primary, ctx, &run);
  xfr_log_failures(ctx, &run);
  logev_post(LOGC_XFER_IN, 1, NULL, 0, "[AXFR] zone %s: refresh done: %d of %d primary(ies) asked, transferred from #%d (0: none), up to date %d, behind %d, failed %d, deferred by quota %d",
             ctx->domain, run.tried, ctx->nprim, run.transferred_idx + 1, run.uptodate, run.behind, run.failed, run.deferred);
  if (ctx->entry) {
    /* karictl stats / alerts transfer-failures-above: the refresh failed at every primary that was asked (an up-to-date or "behind" answer is not a failure) */
    if (run.tried > 0 && run.failed == run.tried) {
      ZONE_OBS_ADD(ctx->entry, xfer_failed, 1);       /* (the zone has an extension: a refresh is of a secondary) */
      atomic_fetch_add_explicit(&g_xfer_failed_total, 1, memory_order_relaxed);
    }
    /* The ones that were asked have failed, and others could not be asked yet: those have the zone, perhaps.  The next refresh is at the retry time, or before that when one of them can be asked (the tick) */
    const uint32_t later = run.tried > 0 && run.transferred_idx < 0 && run.uptodate == 0 && !ctx->outdated ? run.later : 0;
    zone_x_t *const lx = later ? zone_x_need(ctx->entry) : zone_x(ctx->entry);
    if (lx) {
      atomic_store_explicit(&lx->xfr_later_at, time(NULL) + XFR_LATER_S, memory_order_relaxed);
      atomic_store_explicit(&lx->xfr_later, later, memory_order_relaxed);
    }
    if ((run.tried == 0 && run.deferred > 0) || (ctx->outdated && run.transferred_idx < 0 && run.uptodate == 0)) {
      /* every primary was at its transfers-per-ns quota: look again at the next tick instead of waiting for the retry time */
      atomic_store_explicit(&ctx->entry->next_check, time(NULL) + 1, memory_order_release);
    }
    /* 0.7: the copy in the zone store follows the outcome, while this thread still holds is_transferring (the one writer of the
     * record's state) and no lock; the transfer slot stays held during the put */
    const int outcome = run.transferred_idx >= 0 ? XFR_OUT_TRANSFERRED : run.uptodate > 0 ? XFR_OUT_UPTODATE : run.tried > 0 ? XFR_OUT_FAILED : XFR_OUT_NONE;
    if (outcome == XFR_OUT_TRANSFERRED || outcome == XFR_OUT_UPTODATE) {
      zone_x_t *rx = zone_x_need(ctx->entry);
      if (rx) atomic_store_explicit(&rx->xfr_refreshed, true, memory_order_release);
      if (rx) atomic_store_explicit(&rx->xfr_ok_ms, asked_ms, memory_order_release);
    }
    if (outcome != XFR_OUT_NONE) {                 /* (0.8 B3: a feed says how old the zone is) */
      zone_x_t *const fx = zone_x_need(ctx->entry);
      if (fx) atomic_store_explicit(&fx->xfr_failed, outcome == XFR_OUT_FAILED, memory_order_release);
    }
    const xfr_store_ops_t *xo = atomic_load_explicit(&g_xfr_ops, memory_order_acquire);
    if (xo && xo->after_refresh && outcome != XFR_OUT_NONE) xo->after_refresh(ctx->entry, outcome, attempt_at);
    atomic_store_explicit(&ctx->entry->is_transferring, false, memory_order_release);
  }
  for (int i = 0; i < ctx->nprim; i++)             /* the decoded TSIG secrets copied into the primaries */
    OPENSSL_cleanse(ctx->prim[i].tsig_secret_decoded, sizeof(ctx->prim[i].tsig_secret_decoded));
  free(ctx);
  if (bg_snap)
    release_zone_snapshot(bg_snap);
  /* the scheduler (the control thread) took the slot before it started this thread; a caller that did not (a unit test) must not drive the count negative */
  xfr_slot_give_back(&g_xfr_in_active);
  atomic_fetch_sub_explicit(&g_xfers_running, 1, memory_order_relaxed);
  pthread_exit(NULL);
}

#ifndef KARIDNS_AXFR_MSG_LIMIT
#define KARIDNS_AXFR_MSG_LIMIT 65000
#endif

typedef struct {
  uint8_t *res;
  uint16_t offset;
  uint16_t q_offset;
  uint16_t answers;
  compress_ctx_t comp_ctx;
  compress_seen_t seen; /* the names of this message (compress_name()) */
  const uint8_t *req;
  const xfr_out_t *out;
  bool is_extended_axfr;
  bool send_opt;         /* the request had an OPT: so has every message */
  bool opt_sent;         /* the first one is out, with the options that belong to the transfer as a whole */
  bool is_subsequent;
  tsig_key_t *tsig_key;
  uint8_t tsig_mac[64];
  size_t tsig_mac_len;
  edns_info_t resp_edns;
  const struct sockaddr_storage *client_addr;
  socklen_t client_len;
  const struct sockaddr_storage *server_addr;
  bool has_server_addr;
  const char *domain;
  const zone_image_view_t *view; /* B8t-1: a standard AXFR carries the requester's view: the RRs it does not see are left out (NULL = no filtering) */
  xext_t xe;            /* Extended AXFR: the one encoder of the extension records (dns_wire.h), state markers included */
  bool wrap_apex_soa;   /* B8t-2 (v3, several or restricted SOA RRs): every apex SOA RR of the body is a 65406 wrapper */
  bool one_answer;      /* batch 5: the server statement of the requester says `transfer-format one-answer`: one RR in every message (BIND xfrout.c, RFC 5936 §2.2 allows it) */
  uint32_t nmsgs, nrecs; /* batch 14: what has been sent (the statistics of the "ended" line: messages, RRs, octets of the messages) */
  uint64_t nbytes;
  const char *why;       /* batch 14: why a send function returned -1 ("aborted: ..." of the log) */
} axfr_emit_ctx_t;

/* one message went out */
static void axfr_count_sent(axfr_emit_ctx_t *ec, uint16_t answers, size_t len) {
  ec->nmsgs++;
  ec->nrecs += answers;
  ec->nbytes += len;
  /* 0.7 M3, debug 3: one line per message sent */
  logev_post(LOGC_XFER_OUT, 3, NULL, 0, "[AXFR] zone '%s': message %u sent: %u RR(s), %zu octets%s", ec->domain ? ec->domain : "", (unsigned)ec->nmsgs, (unsigned)answers, len,
             ec->tsig_key ? ", TSIG in use" : "");
}

/* The place of this thread in transfers-out, which xfr_out_start() has taken (a thread that a unit test starts has none, and the count stays 0) */
static _Thread_local bool g_out_place = false;
static void xfr_out_leave_place(void) {
  if (g_out_place) xfr_slot_give_back(&g_xfr_out_active);
  g_out_place = false;
}

/* One message of a transfer, or its one error answer, to the client.  NULL, or why it could not be sent.
 * last: over TLS the client asks for its next zone on the same connection as soon as it has this message, and would be refused if this thread still had its place in transfers-out, although it keeps to
 * the limit.  So the place is given back just before the message can be seen, and not before there is room for it.  (Over TCP it is at the end of the thread) */
static const char *xfr_out_send(const xfr_out_t *out, const uint8_t *msg, size_t len, bool last) {
  if (out->ops) {
    const char *const why = last ? out->ops->room(out->ch, len) : NULL;
    if (why) return why;
    if (last) xfr_out_leave_place();
    return out->ops->send(out->ch, msg, len);
  }
  return send_tcp_dns_message(out->fd, msg, len) < 0 ? "the message could not be sent to the client (closed, or a time limit of the transfer)" : NULL;      /* RFC 7766 §8 */
}

/* That was the last one.  (Over TCP the kernel has them, and the connection is closed behind them) */
static void xfr_out_complete(const xfr_out_t *out) {
  if (out->ops) out->ops->complete(out->ch);
}

static uint8_t xfr_tap_proto(const xfr_out_t *out) { return out->transport == XFR_OVER_TLS ? DNSTAP_PROTO_DOT : IPPROTO_TCP; }

/* The message under construction goes out: `len` octets, with ANCOUNT, the OPT and the TSIG added here.  0, or -1 (ec->why).
 * RFC 9103 §6.3.4: "if an OPT record is present in a received AXFR request, compliant responders MUST include an OPT record in each of the subsequent AXFR responses" (RFC 5936 §2.2.5 had only the
 * first as SHOULD); over TCP too, as BIND 9.20 does.  EXPIRE (RFC 7314), the KariDNS extension and EDE are about the transfer and stand in the first one only; the DO bit of the request in all
 * (RFC 3225 §3: "The DO bit of the query MUST be copied in the response").  Over TLS edns-tcp-keepalive stands in the first one as well (RFC 9103 §6.3.4, RFC 7828).
 * The room: the RRs end at KARIDNS_AXFR_MSG_LIMIT, 535 octets before the longest message; an OPT without options is 11, the longest TSIG RR under 400 (RFC 8945 §4.2: two names of 255 at most, but
 * the algorithm is one of ours, and a MAC of 64). */
static int axfr_send_message(axfr_emit_ctx_t *ec, uint16_t len, bool last) {
  ec->res[6] = (uint8_t)(ec->answers >> 8);
  ec->res[7] = (uint8_t)(ec->answers & 0xFF);
  if (ec->send_opt) {
    uint16_t arcount = 0;
    const bool alive = ec->resp_edns.has_keepalive_query;      /* (over TLS, the first message: the one option here whose value comes from the configuration) */
    server_config_t *cfg = NULL;
    if (alive) {
      rcu_aux_read_lock();
      cfg = acquire_config_snapshot();
      edns_resp_transport(true, false);
    }
    assemble_edns_opt(ec->res, 65535, &len, &arcount, &ec->resp_edns, 0, true, cfg);
    if (alive) {
      edns_resp_transport(false, false);
      if (cfg) release_config_snapshot(cfg);
      rcu_aux_read_unlock();
    }
    ec->res[10] = (arcount >> 8) & 0xFF;
    ec->res[11] = arcount & 0xFF;
    if (!ec->opt_sent) ec->resp_edns = (edns_info_t){ .present = true, .dnssec_ok = ec->resp_edns.dnssec_ok, .delegation_ext = ec->resp_edns.delegation_ext };
    ec->opt_sent = true;
  }
  if (ec->tsig_key) {
    size_t sign_len = len;
    if (tsig_sign_packet(ec->res, &sign_len, 65535, ec->tsig_key, 0, ec->tsig_mac, &ec->tsig_mac_len, NULL, 0, ec->is_subsequent) != 0) {
      ec->why = "TSIG signing of a message failed";
      return -1;
    }
    ec->is_subsequent = true;
    len = (uint16_t)sign_len;
  }
  write_dnstap_event(NULL, 2 /*AUTH_RESPONSE*/, ec->res, len, (const struct sockaddr *)ec->client_addr, ec->client_len,
                     ec->has_server_addr ? (const struct sockaddr *)ec->server_addr : NULL, ec->has_server_addr, xfr_tap_proto(ec->out));
  ec->why = xfr_out_send(ec->out, ec->res, len, last);
  if (ec->why) return -1;
  axfr_count_sent(ec, ec->answers, len);
  return 0;
}

/* The names of a new message: only the question so far.  A transfer keeps the letters of every name as they are in the zone (RFC 5936 §3.4: "when comparing
 * for the purposes of message compression for AXFR, "a" is not equal to "A""; BIND 9.20 lib/ns/xfrout.c: DNS_COMPRESS_CASE). */
static void axfr_comp_start(axfr_emit_ctx_t *ec) {
  compress_ctx_init_packet(&ec->comp_ctx);
  ec->comp_ctx.keep_case = true;
  ec->comp_ctx.seen = &ec->seen;
  compress_seen_reset(&ec->seen);
  register_wire_name_for_compression(ec->res, ec->q_offset, DNS_HEADER_SIZE, &ec->comp_ctx);
}

/* One RR to send: a builder record (IXFR history, KariDNS markers) or RR `rr` of a zone image (S5 B-2: the zone itself) */
static int axfr_write_item(axfr_emit_ctx_t *ec, const dns_record_t *rec, const zone_image_t *img, uint32_t rr) {
  if (img) {
    uint32_t ttl = zone_image_rr_ttl(img, rr);
    /* as axfrdns does (behavioural reference, djbdns 1.05): a tinydns countdown RR (TTL 0 with a time stamp) is sent with TTL 2 */
    const zone_image_ext_t *ext = ec->view ? zone_image_rr_ext(img, rr) : NULL;
    if (ext && ext->ttd != 0 && (ext->flags & ZONE_IMAGE_EXT_COUNTDOWN)) ttl = 2;
    return image_serialize_rr(img, rr, ec->res, KARIDNS_AXFR_MSG_LIMIT, &ec->offset, &ec->comp_ctx, NULL, ttl);
  }
  return serialize_dns_record(ec->res, KARIDNS_AXFR_MSG_LIMIT, &ec->offset, rec, &ec->comp_ctx, NULL, 0xFFFFFFFF);
}

static int axfr_emit_item(axfr_emit_ctx_t *ec, const dns_record_t *rec, const zone_image_t *img, uint32_t rr) {
  uint16_t prev_offset = ec->offset;
  if ((ec->one_answer && ec->answers > 0) || axfr_write_item(ec, rec, img, rr) < 0) {   /* the message is full, or (one-answer) holds its RR already */
    if (axfr_send_message(ec, prev_offset, false) < 0) return -1;

    /* 次のパケットの準備（QDCOUNT=1 と質問セクションを必ず引き継ぐ） */
    ec->offset = ec->q_offset;
    ec->answers = 0;
    /* the header and the question are rewritten below; what follows q_offset is written by the next RRs and only ec->offset octets are sent,
     * so the rest of the 64 KiB buffer is not cleared again for every message */
    memcpy(ec->res, ec->req, ec->q_offset); /* クエリのヘッダと質問セクションをそのままコピー */
    dns_init_response_header(ec->res, ec->req, 0, true); /* QR=1 AA=1、RA/Z/AD/TC は写さない (R-05) */
    ec->res[6] = 0; ec->res[7] = 0; ec->res[8] = 0; ec->res[9] = 0; ec->res[10] = 0; ec->res[11] = 0;

    axfr_comp_start(ec);

    if (axfr_write_item(ec, rec, img, rr) < 0) {
      kdns_logc(LOGC_XFER_OUT, LOG_ERR, "[AXFR] Record too large to fit in any TCP message (name=%s type=%u), aborting transfer",
             img ? zone_image_name_text(img, zone_image_rr_name(img, rr)) : (rec->name ? rec->name : "(null)"),
             img ? zone_image_rr_type(img, rr) : rec->type_code);
      ec->why = "a record is too large for any message";
      return -1;
    }
  }
  ec->answers++;
  return 0;
}

static int axfr_emit_record(axfr_emit_ctx_t *ec, const dns_record_t *rec) { return axfr_emit_item(ec, rec, NULL, 0); }

/* the output of xext_t: the records go into the message stream like any other */
static int axfr_xext_emit(void *ud, const dns_record_t *rec) { return axfr_emit_record((axfr_emit_ctx_t *)ud, rec); }

/* A zone RR (builder record of the IXFR history, or image RR) with the Extended AXFR state markers around it */
static int axfr_emit_zone_item(axfr_emit_ctx_t *ec, const dns_record_t *rec_item, const zone_image_t *img, uint32_t rr) {
  const zone_image_ext_t *ext = img ? zone_image_rr_ext(img, rr) : NULL;
  const char *item_loc_tag = img ? (ext ? zone_image_str(img, ext->loc_tag_off) : NULL) : rec_item->bind_location_tag;
  const char *item_ecs_tag = img ? (ext ? zone_image_str(img, ext->ecs_tag_off) : NULL) : rec_item->ecs_subnet_tag;
  const char *item_tloc = img ? (ext ? ext->loc : "\0") : rec_item->tinydns_loc;
  int64_t item_ttd = img ? (ext ? ext->ttd : 0) : (int64_t)rec_item->tinydns_ttd;
  if (!ec->is_extended_axfr) {
    /* B8t-1: a standard AXFR is the zone as the requester sees it now (axfrdns.c: the location of the client, the time stamps of
     * now); a record it does not see is not sent. Locations and tags are not sent: the requester has no use for them. */
    if (ec->view && img) {
      uint32_t ttl;
      if (!zone_image_rr_visible(img, rr, ec->view, &ttl)) return 0;
      return axfr_emit_item(ec, rec_item, img, rr);
    }
    if (item_loc_tag != NULL || item_ecs_tag != NULL || item_tloc[0] != 0 || item_tloc[1] != 0 || item_ttd != 0) {
      /* Skip tagged records in fallback mode */
      return 0;
    }
    return axfr_emit_item(ec, rec_item, img, rr);
  }

  if (xext_select(&ec->xe, item_loc_tag, item_ecs_tag) < 0) return -1;
  if (xext_rr_is_tinydns(item_tloc, item_ttd) ||
      (ec->wrap_apex_soa && img && zone_image_rr_type(img, rr) == 6 && zone_image_rr_name(img, rr) == img->apex_name)) {
    dns_record_t wrap_rec;
    uint8_t wrap_buf[4096];
    if (img ? wrap_tinydns_image_rr(img, rr, &wrap_rec, wrap_buf, sizeof(wrap_buf))
            : wrap_tinydns_record(rec_item, &wrap_rec, wrap_buf, sizeof(wrap_buf))) {
      return axfr_emit_record(ec, &wrap_rec);
    } else {
      return axfr_emit_item(ec, rec_item, img, rr);
    }
  }
  return axfr_emit_item(ec, rec_item, img, rr);
}

static int axfr_emit_zone_record(axfr_emit_ctx_t *ec, const dns_record_t *rec_item) {
  return axfr_emit_zone_item(ec, rec_item, NULL, 0);
}

/* The SOA that opens the deleted or the added part of an IXFR difference (RFC 1995 §4): sent as it is (not wrapped), but in an Extended
 * transfer the LOC / ECS state is set to the SOA's own tags first, so that it does not take the tag of the RR sent before it. */
static int axfr_emit_ixfr_soa(axfr_emit_ctx_t *ec, const dns_record_t *soa) {
  if (ec->is_extended_axfr && xext_select(&ec->xe, soa->bind_location_tag, soa->ecs_subnet_tag) < 0) return -1;
  return axfr_emit_record(ec, soa);
}

/* 転送要求への1通だけのエラー応答 (RFC 5936 §2.2: 質問セクションを写し、それで転送を終える)。
 * 質問セクションまで (写す数は BIND と同じ: dns_error_qd_echo()) で切り (Rule 3)、要求に OPT があれば OPT と、send_ede (send-extended-errors) なら
 * EDE を付け (RFC 6891 §6.1.1、RFC 8914)、検証できた TSIG があれば同じ鍵で署名する (RFC 8945 §5.3)。aa は応答の AA ビット。
 * ede_code 0xFFFF は EDE なし、ede_text NULL は EXTRA-TEXT なし。 */
static void axfr_send_error(const xfr_out_t *out, const uint8_t *req, uint16_t req_len, uint8_t rcode, bool aa,
                            bool send_ede, uint16_t ede_code, const char *ede_text,
                            tsig_key_t *tsig_key, const uint8_t *req_mac, size_t req_mac_len,
                            const struct sockaddr_storage *client_addr, socklen_t client_len,
                            const struct sockaddr_storage *server_addr, bool has_server_addr) {
  /* a TCP message (RFC 7766 §8: no 512-octet limit): the question (a name of up to 255 octets), the OPT with a cookie and an EDE text, and the
   * TSIG RR (a key name of up to 255 octets, a MAC of up to 64) can be more than 512 octets, and then nothing at all was sent */
  uint8_t res_buf[4096];
  edns_info_t req_edns_r = {0};
  bool edns_ok = req_len >= DNS_HEADER_SIZE &&
                 parse_edns_opt(req, req_len, (uint16_t)((req[4] << 8) | req[5]), (uint16_t)((req[6] << 8) | req[7]),
                                (uint16_t)((req[8] << 8) | req[9]), (uint16_t)((req[10] << 8) | req[11]),
                                &req_edns_r) == 0 && req_edns_r.present;
  req_edns_r.ede_count = 0;
  if (edns_ok && ede_code != 0xFFFF) add_ede(&req_edns_r, send_ede, ede_code, ede_text);
  dns_qsection_t qs;                          /* (the question section walked once) */
  dns_question_section_check(req, req_len, &qs);
  const bool tls = out->transport == XFR_OVER_TLS;
  int built;
  rcu_aux_read_lock();                        /* (the configuration is read in a read section only; they nest) */
  server_config_t *const ccfg = edns_ok && (tls || req_edns_r.has_cookie) ? acquire_config_snapshot() : NULL;
  /* 0.7, RFC 7873 §5.2.3 (as the query path and BIND 9.20, whose transfer errors go through ns_client_error() after process_opt()): a server
   * cookie made now, with the configuration's secret, never the request's COOKIE echoed */
  if (edns_ok && req_edns_r.has_cookie) {
    char cip[IP_TEXT_SIZE];
    const bool have_ip = client_addr && client_ip_text(client_addr, cip) && cip[0];
    edns_set_answer_cookie(ccfg, have_ip ? cip : NULL, &req_edns_r);
  }
  /* over TLS as the refusals of msg_serve(): edns-tcp-keepalive, and padded when the request was (RFC 7830 §4; only the messages with zone data are not: RFC 9103 §7.9.1) */
  if (tls) edns_resp_transport(true, req_edns_r.has_padding);
  built = dns_build_error_response_qs(&qs, req, req_len, res_buf, sizeof(res_buf), rcode, 0, qs.echo,
                                      edns_ok ? &req_edns_r : NULL, true, tls ? ccfg : NULL);
  if (tls && built > 0) {
    const tsig_request_t sig = { .status = tsig_key ? TSIG_REQ_VALID : TSIG_REQ_NONE, .key = tsig_key };
    built = (int)edns_resp_pad_signed(res_buf, (size_t)built, sizeof(res_buf), &sig);
  }
  if (tls) edns_resp_transport(false, false);
  if (ccfg) release_config_snapshot(ccfg);
  rcu_aux_read_unlock();
  if (built <= 0) return;
  if (aa) res_buf[2] |= 0x04;
  size_t copy_len = (size_t)built;
  if (tsig_key) {
    uint8_t mac[64];
    size_t mac_len = 0;
    if (req_mac_len > sizeof(mac)) return;
    if (req_mac_len > 0) memcpy(mac, req_mac, req_mac_len);
    mac_len = req_mac_len;
    if (tsig_sign_packet(res_buf, &copy_len, sizeof(res_buf), tsig_key, 0, mac, &mac_len, NULL, 0, false) != 0)
      return;
  }
  write_dnstap_event(NULL, 2 /*AUTH_RESPONSE*/, res_buf, copy_len,
                     (const struct sockaddr *)client_addr, client_len,
                     has_server_addr ? (const struct sockaddr *)server_addr : NULL,
                     has_server_addr, xfr_tap_proto(out));
  if (!xfr_out_send(out, res_buf, copy_len, true)) xfr_out_complete(out);
}

/* Extended AXFR (KariDNS 拡張) でしか運べないデータがゾーンにあるか。無ければ拡張を求める
 * KariDNS セカンダリの IXFR にも差分で答えられる (X-24)。セカンダリは IXFR を受けると
 * 自分の active を複製して差分を当てるので、拡張データの更新はこの判定で AXFR に回す。 */
static bool zone_has_multiple_or_restricted_soa(const zone_image_t *img);

static bool zone_needs_extended_axfr(const zone_image_t *zone, const zone_db_entry_t *entry, uint8_t ext_ver) {
  if (zone_image_has_zattr(zone) || (zone->flags & (ZONE_IMAGE_F_TINYDNS | ZONE_IMAGE_F_SOA_ATTR)) ||
      zone_has_multiple_or_restricted_soa(zone))
    return true;
  /* version 3 sends the settings (and so the trusted resolvers of the configuration) with an IXFR as well */
  if (ext_ver >= 3) return false;
  bool cfg_trusted = false;
  server_config_t *cfg = acquire_config_snapshot();
  if (cfg) {
    const zone_config_t *zcfg = zone_entry_config(cfg, entry);
    cfg_trusted = (zcfg && zext(zcfg)->ecs_trusted_resolvers_count > 0) || cfg->ecs_trusted_resolvers_count > 0;
    release_config_snapshot(cfg);
  }
  return cfg_trusted;
}

/* B8t-1: the apex has more than one SOA RR, or one that some client does not see */
static bool zone_has_multiple_or_restricted_soa(const zone_image_t *img) {
  if (img->flags & ZONE_IMAGE_F_SOA_ATTR) return true;
  if (img->apex_name == ZONE_IMAGE_NONE) return false;
  uint32_t k = zone_image_rrset_next(img, img->apex_name, 6, zone_image_name_first_rr(img, img->apex_name));
  return k != ZONE_IMAGE_NONE && zone_image_rrset_next(img, img->apex_name, 6, k + 1) != ZONE_IMAGE_NONE;
}

/* R11: what an outbound transfer takes from the configuration.  It is copied in the transfer's start section (send_axfr_response()), so the
 * stream that follows reads no configuration and holds no read section while it waits for the client (a reload or a reconfig frees the old
 * configuration after the grace period).  The transfer is made with the configuration as it was when it started. */
typedef struct {
  char *settings;              /* v3: the settings of the zone as text (TYPE 65408); NULL: none to send */
  size_t settings_len;
  ecs_tag_def_t *tagdefs[2];   /* v3: what of the configuration's location-tags [0] / ecs-tags [1] counts for the zone (copies) */
  int ntagdefs[2];
  char **trusted;              /* the configuration's ecs-trusted-resolvers (Extended AXFR v2 of a zone without its own) */
  int ntrusted;
  char *loc_tag;               /* the requester's location tag (standard AXFR of a zone with per-client RRs); NULL: none */
} xfr_copies_t;

static void xfr_copies_free(xfr_copies_t *c) {
  free(c->settings);
  for (int k = 0; k < 2; k++) free_ecs_tags_array(c->tagdefs[k], c->ntagdefs[k]);
  for (int i = 0; i < c->ntrusted; i++) free(c->trusted[i]);
  free(c->trusted);
  free(c->loc_tag);
  memset(c, 0, sizeof(*c));
}

/* B8t-2 (v3): the settings of the zone as this server applies them to a client of the view, as a TYPE 65408 record; nothing when there are none.  A zone whose data
 * carries its own trusted resolvers does not repeat them.  Of a text that does not fit the record only `allow-transfer { none; }` is sent (logged).  Read section held.
 * -1: out of memory. */
static int xfr_copy_settings(xfr_copies_t *c, server_config_t *cfg, const zone_db_entry_t *entry, const zone_config_t *set, const char *view_name, bool omit_trusted) {
  if (!cfg) return 0;
  char *text = malloc(KARIDNS_SETTINGS_MAX + 1);
  if (!text) return -1;
  size_t len = zone_settings_render_in_view(cfg, set, view_name, omit_trusted, text, KARIDNS_SETTINGS_MAX + 1);
  if (len == (size_t)-1) {
    kdns_logc(LOGC_XFER_OUT, LOG_WARNING, "[AXFR] zone '%s': the settings of the zone are longer than %u octets and are not sent%s", entry->domain, KARIDNS_SETTINGS_MAX,
              text[0] ? ", the secondary is told allow-transfer { none; }" : "");
    len = strlen(text);
  }
  if (len == 0) {
    free(text);
    return 0;
  }
  c->settings = text;
  c->settings_len = len;
  return 0;
}

/* a copy of range r at the end of the definitions *defs: in the last one when it has the same tag.  -1: out of memory */
static int xfr_add_tag_range(ecs_tag_def_t **defs, int *ndefs, const zone_tag_range_t *r) {
  ecs_tag_def_t *d = *ndefs > 0 ? &(*defs)[*ndefs - 1] : NULL;
  if (!d || strcasecmp(d->tag, r->def->tag) != 0) {
    ecs_tag_def_t *nd = realloc(*defs, (size_t)(*ndefs + 1) * sizeof(*nd));
    if (!nd) return -1;
    *defs = nd;
    d = &nd[*ndefs];
    memset(d, 0, sizeof(*d));
    if (!(d->tag = strdup(r->def->tag))) return -1;
    (*ndefs)++;
  }
  if ((d->cidr_count & (d->cidr_count - 1)) == 0) {      /* (full at every power of two) */
    ecs_cidr_entry_t *nc = realloc(d->cidrs, (size_t)(d->cidr_count ? 2 * d->cidr_count : 1) * sizeof(*nc));
    if (!nc) return -1;
    d->cidrs = nc;
  }
  char *text = strdup(r->cidr->cidr);
  if (!text) return -1;
  d->cidrs[d->cidr_count++] = (ecs_cidr_entry_t){ .cidr = text, .parsed = r->cidr->parsed };
  return 0;
}

/* B8t-2 (v3): the tag definitions of the configuration (the zone's location-tags / ecs-tags, else options') for a zone that defines no tags of that kind itself,
 * sent as tag definitions, so that the secondary gives every client the records that this server gives it.  The first definition that covers a client decides,
 * so not only the definitions of the tags that the RRs have are sent but also those that take clients away from them (zone_image_tag_ranges()).  When the tags of the RRs are defined nowhere in the
 * configuration nobody sees those RRs; a definition without a range is sent then, because a secondary that gets none uses its own.  Read section held.
 * -1: out of memory. */
static int xfr_copy_config_tags(xfr_copies_t *c, const zone_image_t *img, const zone_db_entry_t *entry, server_config_t *cfg) {
  for (int kind = ZONE_IMAGE_TAGS_LOCATION; kind <= ZONE_IMAGE_TAGS_ECS; kind++) {
    int nd = 0;
    const ecs_tag_def_t *d = zone_conf_tagdefs(cfg, entry, img, kind, &nd);
    zone_tag_range_t *r = NULL;
    size_t n = 0;
    int rc = d ? zone_image_tag_ranges(img, kind, d, nd, &r, &n) : 0;
    if (rc > 0 && n == 0 && nd > 0) {
      ecs_tag_def_t *none = calloc(1, sizeof(*none));
      if (none && (none->tag = strdup(d[0].tag)) != NULL) {
        c->tagdefs[kind] = none;
        c->ntagdefs[kind] = 1;
      } else {
        free(none);
        rc = -1;
      }
    }
    for (size_t i = 0; rc >= 0 && i < n; i++) rc = xfr_add_tag_range(&c->tagdefs[kind], &c->ntagdefs[kind], &r[i]);
    free(r);
    if (rc < 0) return -1;
  }
  return 0;
}

/* The trusted resolvers of the configuration for a version 2 stream, copied (read section held): the entries that version 3 sends in the settings, so those of a database zone are cut at acl-ceiling.  -1: out of memory. */
static int xfr_copy_trusted(xfr_copies_t *c, const server_config_t *cfg, const zone_config_t *zcfg) {
  const int own = zext(zcfg)->ecs_trusted_resolvers_count, count = own > 0 ? own : cfg->ecs_trusted_resolvers_count;
  if (count <= 0) return 0;
  const size_t cap = 64 + (size_t)count * 64;      /* (an entry is an address with its prefix) */
  char *text = malloc(cap), *save = NULL;
  c->trusted = calloc((size_t)count, sizeof(char *));
  int rc = text && c->trusted ? 0 : -1;
  if (rc == 0 && zone_trusted_render(cfg, zcfg, text, cap) > 0)
    for (char *e = strtok_r(strchr(text, '{') + 1, " ;}\n", &save); e && rc == 0 && c->ntrusted < count; e = strtok_r(NULL, " ;}\n", &save)) {
      if ((c->trusted[c->ntrusted] = strdup(e)) != NULL) c->ntrusted++;
      else rc = -1;
    }
  free(text);
  return rc;
}

static int axfr_emit_settings(axfr_emit_ctx_t *ec, const xfr_copies_t *c) {
  return c->settings ? xext_emit_settings(&ec->xe, c->settings, c->settings_len) : 0;
}

/* One definition, as several records of the same tag when it has more ranges than one record holds (definitions of one tag in a row are one definition) */
#define XFR_TAGDEF_RANGES 1000             /* (a range has at most 44 octets of text) */
static int axfr_emit_tagdef(axfr_emit_ctx_t *ec, bool ecs, const ecs_tag_def_t *def) {
  int at = 0;
  do {
    const int left = def->cidr_count - at;
    const ecs_tag_def_t part = { def->tag, def->cidrs + at, left < XFR_TAGDEF_RANGES ? left : XFR_TAGDEF_RANGES };
    if (xext_emit_tagdef(&ec->xe, ecs, &part) < 0) return -1;
    at += part.cidr_count;
  } while (at < def->cidr_count);
  return 0;
}

static int axfr_emit_config_tags(axfr_emit_ctx_t *ec, const xfr_copies_t *c) {
  for (int kind = 0; kind < 2; kind++)
    for (int d = 0; d < c->ntagdefs[kind]; d++)
      if (axfr_emit_tagdef(ec, kind == 1, &c->tagdefs[kind][d]) < 0) return -1;
  return 0;
}

/* The message under construction: the header and question of the request, QR=1 AA=1 (R-05), no RRs yet.  The caller sets what is particular to it (the
 * view, the extension encoder, one-answer ...) after the call. */
static void axfr_ec_start(axfr_emit_ctx_t *ec, uint8_t *res, const uint8_t *req, size_t q_offset, const xfr_out_t *out, bool is_extended_axfr,
                          tsig_key_t *tsig_key, const uint8_t *req_mac, size_t req_mac_len, const edns_info_t *resp_edns,
                          const struct sockaddr_storage *client_addr, socklen_t client_len, const struct sockaddr_storage *server_addr,
                          bool has_server_addr, const char *domain) {
  memset(ec, 0, sizeof(*ec));
  ec->res = res;
  ec->offset = (uint16_t)q_offset;
  ec->q_offset = (uint16_t)q_offset;
  ec->answers = 0;
  ec->req = req;
  ec->out = out;
  ec->is_extended_axfr = is_extended_axfr;
  ec->send_opt = resp_edns->present;
  ec->opt_sent = false;
  ec->is_subsequent = false;
  ec->tsig_key = tsig_key;
  if (req_mac_len > sizeof(ec->tsig_mac)) req_mac_len = sizeof(ec->tsig_mac);   /* callers pass at most 64 (EVP_MAX_MD_SIZE) */
  if (req_mac_len > 0) {
    memcpy(ec->tsig_mac, req_mac, req_mac_len);
    ec->tsig_mac_len = req_mac_len;
  }
  ec->resp_edns = *resp_edns;
  ec->client_addr = client_addr;
  ec->client_len = client_len;
  ec->server_addr = server_addr;
  ec->has_server_addr = has_server_addr;
  ec->domain = domain;
  memset(res, 0, 65535);
  memcpy(res, req, q_offset);
  dns_init_response_header(res, req, 0, true); /* QR=1 AA=1、RA/Z/AD/TC は写さない (R-05) */
  res[8] = 0;
  res[9] = 0;
  res[10] = 0;
  res[11] = 0;
  axfr_comp_start(ec);
}

/* The last message of the transfer (the RRs not sent yet), signed and sent.  0, or -1: a failure. */
static int axfr_ec_finish(axfr_emit_ctx_t *ec) {
  if (ec->answers == 0) return 0;
  return axfr_send_message(ec, ec->offset, true);
}


/* batch 14: "AXFR started: TSIG k (serial 5)" / "IXFR started: TSIG k (serial 3 -> 5)" (xfrout.c) */
static void xfr_log_started(const char *client_ip, int client_port, const char *domain, const char *mn, const tsig_key_t *key, bool incr, uint32_t from,
                            uint32_t to) {
  if (!logev_wanted(LOGC_XFER_OUT, LOG_LVL_INFO)) return;
  char kn[160] = "", k2[128];
  if (key && key->name) {
    logev_name_text(key->name, k2, sizeof(k2));
    snprintf(kn, sizeof(kn), ": TSIG %s", k2);
  }
  if (incr) xfr_log(LOG_LVL_INFO, client_ip, client_port, domain, "%s started%s (serial %u -> %u)", mn, kn, (unsigned)from, (unsigned)to);
  else xfr_log(LOG_LVL_INFO, client_ip, client_port, domain, "%s started%s (serial %u)", mn, kn, (unsigned)to);
}

/* "AXFR ended: 12 messages, 4000 records, 500000 bytes, 0.123 secs (4065040 bytes/sec) (serial 5)" -- the same words as BIND (xfrout.c) */
static void xfr_log_ended(const char *client_ip, int client_port, const char *domain, const char *mn, const axfr_emit_ctx_t *ec, const struct timespec *t0,
                          uint32_t serial) {
  if (!logev_wanted(LOGC_XFER_OUT, LOG_LVL_INFO)) return;
  struct timespec t1;
  clock_gettime(CLOCK_MONOTONIC, &t1);
  int64_t ms = (int64_t)(t1.tv_sec - t0->tv_sec) * 1000 + (t1.tv_nsec - t0->tv_nsec) / 1000000;
  if (ms < 0) ms = 0;
  uint64_t bps = ms > 0 ? ec->nbytes * 1000 / (uint64_t)ms : ec->nbytes;
  xfr_log(LOG_LVL_INFO, client_ip, client_port, domain, "%s ended: %u messages, %u records, %llu bytes, %u.%03u secs (%llu bytes/sec) (serial %u)", mn,
          (unsigned)ec->nmsgs, (unsigned)ec->nrecs, (unsigned long long)ec->nbytes, (unsigned)(ms / 1000), (unsigned)(ms % 1000), (unsigned long long)bps,
          (unsigned)serial);
}

static void xfr_log_aborted(const char *client_ip, int client_port, const char *domain, const char *mn, const axfr_emit_ctx_t *ec) {
  xfr_log(LOG_LVL_ERROR, client_ip, client_port, domain, "%s aborted: %s (%u messages, %u records, %llu bytes were sent)", mn,
          ec->why ? ec->why : "the transfer could not be completed", (unsigned)ec->nmsgs, (unsigned)ec->nrecs, (unsigned long long)ec->nbytes);
}

/* An outbound AXFR / IXFR (R11).  The transfer serves one version of the zone from its first message to its last: RFC 1035 §6.3 (second
 * paragraph): a primary that creates a new version during an AXFR "should continue to send the old version if possible" and "should never
 * send part of one version and part of another"; RFC 5936 §3: the client is to reconstruct the zone as it exists "for the given zone
 * serial number"; RFC 1995 §4: an IXFR is bracketed by the server's current SOA, so it too belongs to one version.
 *
 * The start section.  Everything the stream needs is taken in one short read section (rcu_aux_read_lock()) at the start; the stream after it
 * holds no read section, so a client that stops reading (up to max-transfer-idle-out, max-transfer-time-out) holds back no grace period: not
 * the reclamation of retired snapshots and versions, not a reload.  What the stream reads after the section, and why each is safe:
 *   - pinned: the zone version (entry->rcu.active at the start, `ver`) by ver->xfr_refs, taken inside the section.  The retire stack does not
 *     free a retired version while its xfr_refs is above 0 (zone_retire_process(), zone_version_retire()); a version that became the zone's
 *     prev goes to the retire stack when it is dropped (zone_prev_drop_locked()) or is freed with the entry (below).  The version's image
 *     (zone_image_t: RRs, names, RDATA, the tag and location strings, the extended attributes) is frozen when the version is made
 *     (zone_image_freeze()) and never written after; the writers (reload, UPDATE, rollback, inbound transfer, database install) build a new
 *     version and publish it.  ver->glue, ->generation and ->counted are written after the publication, and the stream reads none of them.
 *   - held by the caller: the zone entry (zone_db_entry_t).  axfr_worker_thread() gets it with a reference (xfr_entry_hold(): snapshot_refs
 *     and active_axfr) taken by the TCP dispatch or by dbreg_xfr_acquire(); the last reference frees it (free_zone_db_entry()), so the entry
 *     outlives the stream even when the zone is removed from the configuration, changes type or is replaced in the database.  Of the entry the
 *     stream reads domain and view_name (written when the entry is made) and, at the start, the atomics of the RFC 7314 EXPIRE value.
 *   - refcounted: the IXFR differences (ixfr_txn_t), taken under ixfr_history.lock with ref_count; their records live in the difference's own
 *     arena.  A difference that leaves the history meanwhile is freed by the last release.
 *   - copied: every value from the configuration (xfr_copies_t and the locals below): send-extended-errors, the server statement's
 *     transfer-format and provide-ixfr, the decision for an Extended AXFR, the location tag of the requester (zone_client_view() can point it
 *     into the configuration), the settings text (v3), the tag definitions of the configuration (v3) and its trusted resolvers.  Revoking
 *     allow-transfer or changing these during the stream does not change the stream.
 *   - the transfer's own: the TSIG key (a copy, axfr_worker_args_t) and the multi-message signing state (RFC 8945 §5.3.1: the MAC of the
 *     previous message, axfr_emit_ctx_t.tsig_mac), the extended attributes decoded from the image into a local arena (zattr), the message buffer.
 *   - no RCU data: dnstap (write_dnstap_event() with no worker: atomics and the shared ring), the xfer-out log lines (logev / kdns_logc), the
 *     statistics counters.
 * The error answers that are decided in the start section (FORMERR, REFUSED, SERVFAIL) are sent after it. */
static _Thread_local uint64_t t_xfr_rules, t_xfr_zone_rules;      /* axfr_worker_args_t.rules_gen, .zone_rules of this thread (0: not known) */
static bool xfr_rules_changed(const server_config_t *cfg) { return t_xfr_rules && cfg && cfg->rules_gen != t_xfr_rules; }
uint8_t send_axfr_response(const xfr_out_t *out, const char *qname, uint8_t *req,
                        uint16_t req_len, tsig_key_t *tsig_key, zone_db_entry_t *entry,
                        uint8_t *req_mac, size_t req_mac_len,
                        const struct sockaddr_storage *client_addr, socklen_t client_len,
                        const struct sockaddr_storage *server_addr, bool has_server_addr) {
  return send_axfr_response_in_view(out, qname, req, req_len, tsig_key, entry, NULL, req_mac, req_mac_len, client_addr, client_len, server_addr, has_server_addr);
}

uint8_t send_axfr_response_in_view(const xfr_out_t *out, const char *qname, uint8_t *req,
                        uint16_t req_len, tsig_key_t *tsig_key, zone_db_entry_t *entry, const char *view_name,
                        uint8_t *req_mac, size_t req_mac_len,
                        const struct sockaddr_storage *client_addr, socklen_t client_len,
                        const struct sockaddr_storage *server_addr, bool has_server_addr) {
  char cip[INET6_ADDRSTRLEN];
  const int cport = xfr_client_text(client_addr, cip, sizeof(cip));
  /* the answer the start section decides: the stream, an error answer (err_rcode, err_ede, err_text), or nothing (a zone without an apex SOA) */
  enum { XS_STREAM, XS_ERROR, XS_SILENT } outcome = XS_STREAM;
  uint8_t err_rcode = 0;
  uint16_t err_ede = 0xFFFF;
  const char *err_text = NULL;
  const char *start_why = NULL;          /* the stream cannot be made (out of memory in the start section): aborted, logged */
  xfr_copies_t cp;
  memset(&cp, 0, sizeof(cp));
  zone_version_t *ver = NULL;            /* pinned (xfr_refs) from the start section to the end of the stream */
  const zone_image_t *current_zone = NULL;
  zone_arena_t zattr;                    /* Extended AXFR: the zone level tables, decoded from the image (freed at the end) */
  zone_arena_init(&zattr);
  ixfr_txn_t *txn_list[MAX_IXFR_HISTORY];
  int txn_count = 0;
  bool send_ede = true, is_extended_axfr = false, v3 = false, soa_multi = false, send_ixfr = false, one_answer = false;
  bool ixfr_asked = false, client_up_to_date = false;
  uint16_t qtype = 0;
  size_t q_offset = 0;
  uint32_t client_serial = 0, current_serial = 0, frame_rr = ZONE_IMAGE_NONE;
  edns_info_t resp_edns = {0};
  zone_image_view_t xview = { {0, 0}, NULL, NULL, 0 };
  bool use_view = false;
  const char *mn = "AXFR";
  struct timespec t0;

  rcu_aux_read_lock();
  /* (one configuration for all that is decided here: a reload can come at any moment) */
  server_config_t *const cfg = acquire_config_snapshot();
  /* send-extended-errors for the error answers below (with no configuration the default, yes) */
  send_ede = cfg ? cfg->send_extended_errors : true;
  /* RFC 5936 §2.1, RFC 1995 §3: a request that is not shaped like a transfer request is answered with FORMERR and no transfer.  The TCP dispatch has
   * checked it already; this keeps a direct caller from reading a question or a serial the request does not have. */
  const xfr_shape_t shape = xfr_request_shape(req, req_len, &qtype, &q_offset, &client_serial);
  if (shape != XFR_SHAPE_OK) {
    xfr_log_denied(cip, cport, entry ? entry->domain : qname, 1, 252, XD_BAD_REQUEST, (uint32_t)shape);
    outcome = XS_ERROR;
    err_rcode = 1;
    goto start_done;
  }
  /* RFC 5936 §2.1.2, RFC 1995 §3: QCLASS is the class of the zone, and every zone here is IN; a transfer of another class has no zone (the TCP dispatch has
   * answered it already: this is for a direct caller) */
  const uint16_t req_class = (uint16_t)((req[q_offset - 2] << 8) | req[q_offset - 1]);
  if (!entry || req_class != 1) {
    xfr_log_denied(cip, cport, qname, req_class, qtype, XD_NOZONE, 0);
    /* 権威を持たないゾーンへの転送要求: REFUSED、AA=0 (R-06)、EDE 20 Not Authoritative (RFC 8914 §4.21)、UDP と TCP の受付と同じ */
    outcome = XS_ERROR;
    err_rcode = 5;
    err_ede = 20;
    err_text = "This server is not authoritative for the queried zone";
    goto start_done;
  }
  /* 0.8: a reload with other rules came between the check of the request and now (t_xfr_rules): the zone, or what the client may have of it, can be another one, and nobody has judged that.  SERVFAIL: the
   * client asks again, or another server */
  if (xfr_rules_changed(cfg)) {
    xfr_log(LOG_LVL_INFO, cip, cport, entry->domain, "request denied: the configuration changed meanwhile (SERVFAIL)");
    outcome = XS_ERROR;
    err_rcode = 2;
    goto start_done;
  }
  /* ... and so can those of one zone, with its next version: a zone of the database, or a secondary with the settings of its primary.  One reading of its settings (`set`) counts for all that is decided and
   * copied here, and at the end it has to be the one in force still: then the version that is read behind it is the one that it belongs to, or the one before (`ahead`) */
  const zone_config_t *const set = cfg ? zone_entry_config(cfg, entry) : NULL;
  if (t_xfr_zone_rules && t_xfr_zone_rules != ixfr_rules_of(cfg, entry)) {
    xfr_log(LOG_LVL_INFO, cip, cport, entry->domain, "request denied: the settings of the zone changed meanwhile (SERVFAIL)");
    outcome = XS_ERROR;
    err_rcode = 2;
    goto start_done;
  }
  const bool ahead = atomic_load_explicit(&entry->data_follows, memory_order_acquire);      /* (before the version: when it is over, the new one is there) */
  ver = zone_version_for(entry, cfg);
  current_zone = ver->image;
  if (!current_zone || current_zone->n_rrs == 0) {
    /* X-19: まだデータの無いゾーン (未転送のセカンダリなど)。何も送らないとクライアントは
     * タイムアウトまで待つので、SERVFAIL と EDE 14 Not Ready (RFC 8914 §4.15) で終える。 */
    xfr_log(LOG_LVL_WARNING, cip, cport, entry->domain, "request denied: the zone has no data yet (SERVFAIL, Not Ready)");
    ver = NULL;
    outcome = XS_ERROR;
    err_rcode = 2;
    err_ede = 14;
    err_text = "Zone not loaded";
    goto start_done;
  }
  const uint32_t was = ahead ? atomic_load_explicit(&ver->rules_before, memory_order_acquire) : 0;
  if (was && was != rules_mark(ixfr_rules_of(cfg, entry))) {
    /* 0.8: the settings that came with the next version are in force already, and that is still being installed: who may transfer the zone now need not have been allowed to see this one */
    xfr_log(LOG_LVL_INFO, cip, cport, entry->domain, "request denied: another version with other settings is being installed (SERVFAIL)");
    ver = NULL;
    outcome = XS_ERROR;
    err_rcode = 2;
    goto start_done;
  }
  /* Review of 2026-12-11, R2-1: a secondary whose expire timer has run out (RFC 1034 §4.3.5: its copy is obsolete) is transferred exactly when it is still
   * answered from: zone_expiry_state() is the decision of the query path (serve-stale and secondary-stale-max, RFC 8767 §4, §5; the same clock).  Not
   * answered (ZX_EXPIRED): every transfer of it (AXFR, IXFR, the up-to-date SOA, Extended AXFR) gets the error of a query, SERVFAIL without AA and EDE 24
   * Invalid Data (RFC 8914 §4.25: "its most recent zone being too old or having expired"), in the one error message of RFC 5936 §2.2 (the question copied,
   * no SOA), and none of its records.  ZX_STALE: the transfer goes on and its first message carries EDE 3 Stale Answer (RFC 8914 §4.4) as the answer of a
   * query does.  The RFC 7314 EXPIRE value (0 once expired, zone_expire_option_value()) is unchanged. */
  bool stale_xfr = false;
  {
    const int zx = zone_expiry_state(cfg, entry);
    if (zx == ZX_EXPIRED) {
      xfr_log(LOG_LVL_WARNING, cip, cport, entry->domain, "request denied: the zone has expired (SOA EXPIRE exceeded) and is not served stale (SERVFAIL, EDE 24)");
      ver = NULL;
      outcome = XS_ERROR;
      err_rcode = 2;
      err_ede = 24;
      err_text = "Zone expired (SOA EXPIRE exceeded)";
      goto start_done;
    }
    stale_xfr = zx == ZX_STALE;
  }
  /* the pin: taken inside the read section, so that a writer that retires `ver` after this sees it once its grace period is over */
  atomic_fetch_add_explicit(&ver->xfr_refs, 1, memory_order_acq_rel);

  bool is_ixfr = (qtype == 251);
  ixfr_asked = is_ixfr;                  /* (is_ixfr says "answer incrementally" below, and goes false for an AXFR-style answer) */
  /* (RFC 1995 §3: an IXFR request has the SOA of the client's version in its Authority section; client_serial is its serial, checked by
   * xfr_request_shape() above, which answers FORMERR for a request without one, as BIND does with "IXFR request missing SOA") */
  uint16_t req_qd = (req[4] << 8) | req[5];
  uint16_t req_an = (req[6] << 8) | req[7];
  uint16_t req_ns = (req[8] << 8) | req[9];
  uint16_t req_ar = (req[10] << 8) | req[11];
  edns_info_t req_edns = {0};
  uint8_t ext_ver = 0; /* B8t-2: the version of the stream: what the requester speaks, if it is 2 or 3 */
  if (parse_edns_opt(req, req_len, req_qd, req_an, req_ns, req_ar, &req_edns) == 0) {
    if (req_edns.has_karidns_ext && KARIDNS_EXT_VERSION_OK(req_edns.karidns_ext_version)) {
      uint32_t exp_hash = calc_fnv1a_str(entry->domain);
      if (req_edns.karidns_ext_hash == exp_hash) {
        is_extended_axfr = true;
        ext_ver = req_edns.karidns_ext_version;
      }
    }
  }
  v3 = is_extended_axfr && ext_ver >= 3;
  /* R-16, RFC 5936 §2.2.5: 要求に OPT があれば最初のメッセージに OPT を1つ付ける */
  if (req_edns.present) resp_edns.present = true;
  resp_edns.dnssec_ok = req_edns.dnssec_ok;
  resp_edns.delegation_ext = req_edns.delegation_ext;      /* (draft-ietf-dnsop-delext-14 section 4) */
  resp_edns.has_keepalive_query = req_edns.has_keepalive_query && out->transport == XFR_OVER_TLS;      /* (plain TCP: this connection ends with the transfer) */
  if (stale_xfr) {
    /* R2-1: the stale copy of an expired secondary (above): EDE 3 in the OPT of the first message when the request has one (RFC 8914 §2), counted with the
     * stale answers of the query path (secondary.stale_answers) */
    if (req_edns.present) add_ede(&resp_edns, send_ede, 3, "Stale Answer (Zone EXPIRED)");
    atomic_fetch_add_explicit(&g_secondary_stale_answers, 1, memory_order_relaxed);
    xfr_log(LOG_LVL_INFO, cip, cport, entry->domain, "the zone has expired (SOA EXPIRE exceeded): transferring its stale copy (serve-stale)");
  }
  if (is_extended_axfr) {
    resp_edns.present = true;
    resp_edns.has_karidns_ext = true;
    resp_edns.karidns_ext_version = ext_ver;
    resp_edns.karidns_ext_hash = calc_fnv1a_str(entry->domain);
  }
  /* RFC 7314 §3: EXPIRE 付きの AXFR/IXFR には SOA EXPIRE (プライマリ) または
   * expire タイマーの残り (セカンダリ) を最初のメッセージの OPT で返す。 */
  if (req_edns.has_expire_query) {
    resp_edns.present = true;
    resp_edns.send_expire = true;
    resp_edns.send_expire_value = zone_expire_option_value(entry, time(NULL));
  }

  uint32_t soa_rr = zone_image_apex_soa(current_zone); /* the reference SOA: serial, the frame of an Extended AXFR */
  if (soa_rr == ZONE_IMAGE_NONE) {
    outcome = XS_SILENT;
    if (out->transport == XFR_OVER_TLS) {  /* (silence is the end of the connection, which may have other queries and transfers: one error message, RFC 5936 §2.2) */
      xfr_log(LOG_LVL_ERROR, cip, cport, entry->domain, "%s aborted: the zone has no SOA record at its apex (SERVFAIL)", mn);
      outcome = XS_ERROR;
      err_rcode = 2;
    }
    goto start_done;
  }

  /* An Extended AXFR of version 2 cannot carry several or restricted SOA RRs (the frame SOA has no attributes, and the receiver
   * ends the transfer at a second SOA).  Sending such a secondary the reference SOA alone would change what it serves (a hidden
   * SOA would become visible to everybody), so it is refused, as it was by B8t-1; version 3 carries the SOA set (SOA_SET).  A
   * standard AXFR is unaffected. */
  soa_multi = zone_has_multiple_or_restricted_soa(current_zone);
  if (is_extended_axfr && !v3 && soa_multi) {
    kdns_logc(LOGC_XFER_OUT, LOG_WARNING, "[AXFR] zone '%s': Extended AXFR refused: the zone has several or restricted SOA records "
           "(location, time stamp, tag) and the requester speaks version 2 of the extended format, which cannot carry them "
           "(upgrade the secondary)", entry->domain);
    outcome = XS_ERROR;
    err_rcode = 5;
    err_ede = 0;
    err_text = "Extended transfer (version 2) of a zone with several or restricted SOA records is not supported; use version 3";
    goto start_done;
  }

  /* B8t-1: a standard AXFR of a zone with per-client RRs (tinydns locations and time stamps, $LOCATION / $ECS-SUBNET tags) is the zone
   * as the requester sees it now (axfrdns.c): the RRs it does not see are not sent, the opening and closing SOA is the first
   * SOA it sees, and a requester that sees no SOA is refused (REFUSED, EDE 18 Prohibited; RFC 8914 §4.19, as BIND answers a
   * client the zone is not served to). An ECS tag is never matched (a transfer has no client subnet). A zone without such
   * RRs is sent as before. */
  frame_rr = soa_rr;
  if (!is_extended_axfr && (current_zone->flags & ZONE_IMAGE_F_VIEW)) {
    char vip[IP_TEXT_SIZE];
    (void)client_ip_text(client_addr, vip);      /* ("" for no address; zone_client_view() gets it back without inet_pton: dns_cidr.h) */
    zone_client_view(current_zone, cfg, set, vip, false, NULL, 0, &xview, NULL);
    /* R11: the tag can point into the configuration (resolve_bind_location_tag()): the stream uses a copy */
    if (xview.loc_tag && !(cp.loc_tag = strdup(xview.loc_tag))) start_why = "out of memory copying the requester's location tag";
    xview.loc_tag = cp.loc_tag;
    use_view = true;
    frame_rr = zone_image_visible_soa(current_zone, &xview, NULL);
    if (frame_rr == ZONE_IMAGE_NONE) {
      xfr_log(LOG_LVL_INFO, vip, cport, entry->domain, "request denied: the zone is not served to this client (REFUSED)");
      outcome = XS_ERROR;
      err_rcode = 5;
      err_ede = 18;
      err_text = "Transfer refused: the zone is not served to this client";
      goto start_done;
    }
  }

  {
    zone_image_soa_t soa_nums;
    if (zone_image_soa(current_zone, soa_rr, NULL, 0, NULL, 0, &soa_nums) == 0) current_serial = soa_nums.serial;
  }

  /* The `server` statement that covers the requester (batch 5; the view's, else the top-level ones) can say provide-ixfr (it replaces the
   * zone's, view's and options' value for this client: BIND xfrout.c) and transfer-format one-answer. */
  bool provide_ixfr = true;
  {
    const server_stmt_t *srv = config_server_find_sa(cfg, zone_vname(entry), (const struct sockaddr *)client_addr);
    one_answer = srv && (srv->set & SV_TRANSFER_FORMAT) && (srv->bools & SV_B_ONE_ANSWER);
    if (is_ixfr) {
      xfr_eff_t pe;
      xfr_opts_effective_peer(cfg, set, zone_vname(entry), srv, &pe);
      provide_ixfr = pe.provide_ixfr;
    }
  }
  /* R-15, RFC 1995 §2: 同じか新しい版 (RFC 1982 の比較) を持つクライアントには現在の SOA 1件で答える。BIND 9.20 lib/ns/xfrout.c ns_xfr_start():
   * this test (DNS_SERIAL_GE, "is_poll") comes before the provide-ixfr check, so provide-ixfr no does not change the answer to a client that is
   * up to date. */
  client_up_to_date = is_ixfr && (client_serial == current_serial ||
                                  serial_is_newer(client_serial, current_serial));
  /* a version 3 secondary that is behind: it gets the definitions that count now with the whole zone, or an IXFR when it has them (ixfr_tags_seen()) */
  if (v3 && !client_up_to_date) ixfr_tags_seen(entry, ixfr_tags_now(cfg, entry, current_zone));
  /* provide-ixfr no (BIND 9.20 ARM: "only responds with a full zone transfer (AXFR)"; xfrout.c "IXFR delta response disabled due to
   * 'provide-ixfr no;' being set", mnemonic "AXFR-style IXFR"): a client that is behind gets the whole zone, as with ixfr-history 0 (RFC 1995 §4
   * allows an AXFR-style answer to an IXFR request) */
  if (!provide_ixfr && !client_up_to_date) {
    is_ixfr = false;
    if (ixfr_asked)       /* xfrout.c: DEBUG(4) "IXFR delta response disabled due to 'provide-ixfr no;' being set" */
      xfr_log(4, cip, cport, entry->domain, "IXFR delta response disabled due to 'provide-ixfr no;' being set, sending an AXFR-style IXFR");
  }
  /* X-24: 拡張を求める KariDNS セカンダリの IXFR は、拡張でしか運べないデータがあるときだけ
   * Extended AXFR にする。それ以外は通常の IXFR (差分が無ければ下で AXFR) で答える。 */
  if (is_extended_axfr && is_ixfr && !client_up_to_date && zone_needs_extended_axfr(current_zone, entry, ext_ver)) {
    is_ixfr = false;
    xfr_log(LOG_LVL_INFO, cip, cport, entry->domain, "IXFR falling back to AXFR: the zone has data that only an Extended AXFR can carry");
  }
  /* B8t-1: the history of differences is not per client; a standard IXFR of a zone with per-client RRs gets the whole zone as the
   * requester sees it (RFC 1995 §4: the server may answer an IXFR with an AXFR). The up to date answer is the one SOA. */
  if (!is_extended_axfr && is_ixfr && !client_up_to_date && (current_zone->flags & ZONE_IMAGE_F_VIEW)) {
    is_ixfr = false;
    xfr_log(LOG_LVL_INFO, cip, cport, entry->domain, "IXFR falling back to AXFR: the zone has records that depend on the client");
  }

  if (client_up_to_date) {
    send_ixfr = true;
  } else if (is_ixfr) {
    /* RFC 1995 §4: when no incremental answer is available (no history at all with ixfr-history 0, or the client's
     * serial is older than the oldest kept diff) the whole zone is sent, AXFR style */
    const uint64_t rules = ixfr_rules_of(cfg, entry);
    pthread_mutex_lock(&entry->ixfr_history.lock);
    ixfr_rules_keep(&entry->ixfr_history, rules);        /* (differences of other rules go) */
    if (entry->ixfr_history.count > 0) {
    int start_idx = (entry->ixfr_history.head + entry->ixfr_history.cap - entry->ixfr_history.count) % entry->ixfr_history.cap;
    int found_idx = -1;
    for (int i = 0; i < entry->ixfr_history.count; i++) {
      int idx = (start_idx + i) % entry->ixfr_history.cap;
      ixfr_txn_t *txn = entry->ixfr_history.entries[idx];
      if (txn && txn->old_serial == client_serial) {
        found_idx = i;
        break;
      }
    }
    if (found_idx >= 0) {
      bool continuous = true;
      uint32_t expected_serial = client_serial;
      for (int i = found_idx; i < entry->ixfr_history.count; i++) {
        int idx = (start_idx + i) % entry->ixfr_history.cap;
        ixfr_txn_t *txn = entry->ixfr_history.entries[idx];
        if (!txn || txn->old_serial != expected_serial) {
          continuous = false;
          break;
        }
        expected_serial = txn->new_serial;
      }
      if (continuous && expected_serial == current_serial) {
        send_ixfr = true;
        for (int i = found_idx; i < entry->ixfr_history.count; i++) {
          int idx = (start_idx + i) % entry->ixfr_history.cap;
          ixfr_txn_t *txn = entry->ixfr_history.entries[idx];
          if (txn) {
            atomic_fetch_add_explicit(&txn->ref_count, 1, memory_order_acquire);
            txn_list[txn_count++] = txn;
          }
        }
      }
      }
    }
    pthread_mutex_unlock(&entry->ixfr_history.lock);
    /* B8t-2: the differences of a version that had several or restricted SOA RRs cannot say what happened to the SOA set (RFC 1995 §4
     * allows the whole zone instead) */
    bool soa_in_history = false;
    for (int t = 0; t < txn_count && !soa_in_history; t++) {
      int nsoa = 0;
      for (int i = 0; i < txn_list[t]->deleted_count; i++)
        if (txn_list[t]->deleted[i].type_code == 6 && (++nsoa > 1 || dns_record_is_restricted(&txn_list[t]->deleted[i]))) soa_in_history = true;
      nsoa = 0;
      for (int i = 0; i < txn_list[t]->added_count; i++)
        if (txn_list[t]->added[i].type_code == 6 && (++nsoa > 1 || dns_record_is_restricted(&txn_list[t]->added[i]))) soa_in_history = true;
    }
    /* 0.7: a standard IXFR carries no locations, time stamps or tags (axfr_emit_zone_item() leaves restricted RRs out), so a difference that
     * deleted or added a restricted RR cannot be sent as it is: the requester may hold that RR (an AXFR of a version where it saw it), and
     * the deletion would be lost.  The current version has no restricted RR (else the zone went AXFR-style above), so the whole zone is sent:
     * RFC 1995 §2 "the server may choose to transfer the entire zone just as in a normal full zone transfer", in the form of §4 (the entire
     * zone, its SOA the first and the last RR, as an AXFR response with the query type IXFR). */
    bool restricted_in_history = false;
    for (int t = 0; !is_extended_axfr && !soa_in_history && t < txn_count && !restricted_in_history; t++) {
      for (int i = 0; i < txn_list[t]->deleted_count && !restricted_in_history; i++)
        restricted_in_history = dns_record_is_restricted(&txn_list[t]->deleted[i]);
      for (int i = 0; i < txn_list[t]->added_count && !restricted_in_history; i++)
        restricted_in_history = dns_record_is_restricted(&txn_list[t]->added[i]);
    }
    if (soa_in_history || restricted_in_history) {
      for (int t = 0; t < txn_count; t++)
        if (atomic_fetch_sub_explicit(&txn_list[t]->ref_count, 1, memory_order_acq_rel) == 1) free_ixfr_txn(txn_list[t]);
      txn_count = 0;
      send_ixfr = false;
    }
    if (!send_ixfr)       /* xfrout.c: INFO "IXFR version not in journal, falling back to AXFR" */
      xfr_log(LOG_LVL_INFO, cip, cport, entry->domain, soa_in_history ? "IXFR falling back to AXFR: the differences include several or restricted SOA records"
                                                       : restricted_in_history ? "IXFR falling back to AXFR: the differences include records that depend on the client"
                                                                               : "IXFR version not in journal, falling back to AXFR");
  }

  /* what is sent, and the words for the log: an IXFR that is answered with the whole zone is an "AXFR-style IXFR" (xfrout.c) */
  const bool incremental = ixfr_asked && send_ixfr && txn_count > 0;
  mn = incremental ? "IXFR" : is_extended_axfr ? "Extended AXFR" : ixfr_asked ? "AXFR-style IXFR" : "AXFR";
  clock_gettime(CLOCK_MONOTONIC, &t0);
  /* 0.7 M3, debug 1: what the answer will be, and from what (the history of differences kept for the zone, ixfr-history) */
  xfr_log(1, cip, cport, entry->domain, "%s asked (client serial %u, ours %u): answering with %s, %d difference(s) of the history; %s%s%s", ixfr_asked ? "IXFR" : "AXFR",
          (unsigned)client_serial, (unsigned)current_serial, ixfr_asked && client_up_to_date ? "the SOA alone (up to date)" : mn, txn_count,
          is_extended_axfr ? "Extended AXFR version " : "standard format", is_extended_axfr ? (ext_ver >= 3 ? "3" : "2") : "",
          one_answer ? ", one RR per message (transfer-format one-answer)" : "");
  if (ixfr_asked && client_up_to_date)
    xfr_log(1, cip, cport, entry->domain, "IXFR poll up to date (serial %u)%s%s", (unsigned)current_serial, tsig_key && tsig_key->name ? ": TSIG " : "",
            tsig_key && tsig_key->name ? tsig_key->name : "");
  else
    xfr_log_started(cip, cport, entry->domain, mn, tsig_key, incremental, client_serial, current_serial);

  /* the copies of the configuration that the extension records of the stream need (R11: the stream reads no configuration) */
  if (!start_why && !send_ixfr && is_extended_axfr && zone_image_zattr_load(current_zone, &zattr) != 0) start_why = "the extended data of the zone could not be read";
  if (!start_why && v3 && ((send_ixfr && txn_count > 0) || !send_ixfr)) {
    if (xfr_copy_settings(&cp, cfg, entry, set, view_name, zattr.bind_ecs_trusted_resolver_count > 0) != 0 ||
        (!send_ixfr && xfr_copy_config_tags(&cp, current_zone, entry, cfg) != 0))
      start_why = "out of memory copying the settings of the zone for the transfer";
  }
  if (!start_why && !send_ixfr && is_extended_axfr && !v3 && zattr.bind_ecs_trusted_resolver_count == 0) {
    if (cfg && xfr_copy_trusted(&cp, cfg, set) != 0) start_why = "out of memory copying the trusted resolvers for the transfer";
  }
  if (cfg && zone_entry_config(cfg, entry) != set) {
    xfr_log(LOG_LVL_INFO, cip, cport, entry->domain, "%s aborted: another version with other settings came meanwhile (SERVFAIL)", mn);
    outcome = XS_ERROR;
    err_rcode = 2;
  }
start_done:
  rcu_aux_read_unlock();

  if (outcome != XS_STREAM) {
    xfr_out_count(out->transport, outcome == XS_ERROR ? XFR_OUT_REJECTED : XFR_OUT_ABORTED);
    if (outcome == XS_ERROR)
      axfr_send_error(out, req, req_len, err_rcode, false, send_ede, err_ede, err_text, tsig_key, req_mac, req_mac_len,
                      client_addr, client_len, server_addr, has_server_addr);
    for (int t = 0; t < txn_count; t++)
      if (atomic_fetch_sub_explicit(&txn_list[t]->ref_count, 1, memory_order_acq_rel) == 1) free_ixfr_txn(txn_list[t]);
    xfr_copies_free(&cp);
    zone_arena_destroy(&zattr);
    if (ver) atomic_fetch_sub_explicit(&ver->xfr_refs, 1, memory_order_acq_rel);
    return outcome == XS_ERROR ? err_rcode : 0;
  }

  uint8_t *res = start_why ? NULL : calloc(1, 65535);
  if (!res) {
    /* The transfer cannot begin for a reason of this server: SERVFAIL, as BIND (and as the TCP dispatch: msg_serve()), with EDE 0 without a text; the reason is in the log only.  Nothing of the zone
     * was sent yet, so the client gets an answer and not just the end of the connection (RFC 5936 §2.2) */
    if (start_why) xfr_log(LOG_LVL_ERROR, cip, cport, entry->domain, "%s aborted: %s (SERVFAIL)", mn, start_why);
    else xfr_log_denied(cip, cport, entry->domain, 1, qtype, XD_NO_MEMORY, 0);
    xfr_out_count(out->transport, XFR_OUT_REJECTED);
    axfr_send_error(out, req, req_len, 2, false, send_ede, 0, NULL, tsig_key, req_mac, req_mac_len, client_addr, client_len, server_addr, has_server_addr);
    for (int t = 0; t < txn_count; t++)
      if (atomic_fetch_sub_explicit(&txn_list[t]->ref_count, 1, memory_order_acq_rel) == 1) free_ixfr_txn(txn_list[t]);
    xfr_copies_free(&cp);
    zone_arena_destroy(&zattr);
    atomic_fetch_sub_explicit(&ver->xfr_refs, 1, memory_order_acq_rel);
    return 2;
  }

  axfr_emit_ctx_t ec;
  axfr_ec_start(&ec, res, req, q_offset, out, is_extended_axfr, tsig_key, req_mac, req_mac_len, &resp_edns, client_addr, client_len,
                server_addr, has_server_addr, entry->domain);
  ec.view = use_view ? &xview : NULL;
  xext_init(&ec.xe, entry->domain, axfr_xext_emit, &ec);
  ec.wrap_apex_soa = v3 && soa_multi && !send_ixfr;
  ec.one_answer = one_answer;

  if (send_ixfr) {
    if (axfr_emit_item(&ec, NULL, current_zone, frame_rr) < 0) goto axfr_error;
    if (v3 && txn_count > 0 && axfr_emit_settings(&ec, &cp) < 0) goto axfr_error;
    for (int t = 0; t < txn_count; t++) {
      ixfr_txn_t *txn = txn_list[t];
      int soa_del_idx = -1;
      for (int i = 0; i < txn->deleted_count; i++) {
        if (txn->deleted[i].type_code == 6) { soa_del_idx = i; break; }
      }
      if (soa_del_idx >= 0) {
        if (axfr_emit_ixfr_soa(&ec, &txn->deleted[soa_del_idx]) < 0) goto axfr_error;
      }
      for (int i = 0; i < txn->deleted_count; i++) {
        if (i == soa_del_idx) continue;
        if (axfr_emit_zone_record(&ec, &txn->deleted[i]) < 0) goto axfr_error;
      }
      int soa_add_idx = -1;
      for (int i = 0; i < txn->added_count; i++) {
        if (txn->added[i].type_code == 6) { soa_add_idx = i; break; }
      }
      if (soa_add_idx >= 0) {
        if (axfr_emit_ixfr_soa(&ec, &txn->added[soa_add_idx]) < 0) goto axfr_error;
      }
      for (int i = 0; i < txn->added_count; i++) {
        if (i == soa_add_idx) continue;
        if (axfr_emit_zone_record(&ec, &txn->added[i]) < 0) goto axfr_error;
      }
    }
    if (txn_count > 0) {
      if (axfr_emit_item(&ec, NULL, current_zone, frame_rr) < 0) goto axfr_error;
    }
  } else {
    // 1. Initial SOA
    if (axfr_emit_item(&ec, NULL, current_zone, frame_rr) < 0) goto axfr_error;

    // Definitions emitted after first SOA in extended mode
    if (is_extended_axfr) {
      if (v3 && soa_multi) {
        /* the apex SOA RRs are body RRs; the frame (the reference SOA) is not zone data */
        uint16_t nsoa = 0;
        uint32_t k = zone_image_rrset_next(current_zone, current_zone->apex_name, 6, zone_image_name_first_rr(current_zone, current_zone->apex_name));
        for (; k != ZONE_IMAGE_NONE && nsoa < 0xFFFF; k = zone_image_rrset_next(current_zone, current_zone->apex_name, 6, k + 1)) nsoa++;
        if (xext_emit_soa_set(&ec.xe, nsoa) < 0) goto axfr_error;
      }
      if (v3 && axfr_emit_settings(&ec, &cp) < 0) goto axfr_error;
      for (int i = 0; i < zattr.bind_location_tag_count; i++)
        if (axfr_emit_tagdef(&ec, false, &zattr.bind_location_tags[i]) < 0) goto axfr_error;
      for (int i = 0; i < zattr.bind_ecs_tag_count; i++)
        if (axfr_emit_tagdef(&ec, true, &zattr.bind_ecs_tags[i]) < 0) goto axfr_error;
      if (v3 && axfr_emit_config_tags(&ec, &cp) < 0) goto axfr_error;
      /* the zone data's own trusted resolvers, else (version 2 only: version 3 sends them in the settings) the configuration's (copied above) */
      char *const *trusted_res = (zattr.bind_ecs_trusted_resolver_count > 0 && zattr.bind_ecs_trusted_resolvers) ? zattr.bind_ecs_trusted_resolvers : cp.trusted;
      int trusted_count = trusted_res == cp.trusted ? cp.ntrusted : zattr.bind_ecs_trusted_resolver_count;
      if (trusted_count > 0 && trusted_res && xext_emit_trusted(&ec.xe, trusted_res, trusted_count) < 0) goto axfr_error;
      for (int i = 0; i < zattr.location_count; i++) {
        const tinydns_location_entry_t *loc = &zattr.locations[i];
        if (xext_emit_locdef(&ec.xe, loc->code, loc->prefix_bits, loc->prefix) < 0) goto axfr_error;
      }
    }

    /* file order (zone_image_seq_rr), as the builder was walked before */
    for (uint32_t seq = 0; seq < current_zone->n_rrs; seq++) {
      uint32_t rr = zone_image_seq_rr(current_zone, seq);
      if (!ec.wrap_apex_soa && zone_image_rr_type(current_zone, rr) == 6 && zone_image_rr_name(current_zone, rr) == current_zone->apex_name) /* every apex SOA: the frame is the opening and closing SOA (B8t-1: axfrdns.c leaves SOA RRs out of the body); a version 3 SOA set is in the body instead */
        continue;
      if (axfr_emit_zone_item(&ec, NULL, current_zone, rr) < 0) goto axfr_error;
    }

    if (is_extended_axfr && xext_finish(&ec.xe) < 0) goto axfr_error;

    // 3. Trailing SOA
    if (axfr_emit_item(&ec, NULL, current_zone, frame_rr) < 0) goto axfr_error;
  }
  if (axfr_ec_finish(&ec) < 0) goto axfr_error;
  xfr_out_complete(out);

  if (!(ixfr_asked && client_up_to_date))        /* (an up-to-date poll is the one line above) */
    xfr_log_ended(cip, cport, entry->domain, mn, &ec, &t0, current_serial);
  xfr_out_count(out->transport, XFR_OUT_DONE);
  goto axfr_done;

axfr_error:
  xfr_out_count(out->transport, XFR_OUT_ABORTED);
  xfr_log_aborted(cip, cport, entry->domain, mn, &ec);
axfr_done:
  xext_free(&ec.xe);
  zone_arena_destroy(&zattr);
  for (int t = 0; t < txn_count; t++) {
    if (atomic_fetch_sub_explicit(&txn_list[t]->ref_count, 1, memory_order_acq_rel) == 1) {
       free_ixfr_txn(txn_list[t]);
    }
  }
  xfr_copies_free(&cp);
  free(res);
  /* the end of the stream: the version may be freed from now on (nothing below reads it) */
  atomic_fetch_sub_explicit(&ver->xfr_refs, 1, memory_order_acq_rel);
  return 0;
}

/* D1a step 7 (design 7, 12-6): an IXFR for a zone that is in the directory and not in memory, from a client that has the serial the directory has (or a
 * newer one, RFC 1982): the answer is the one current SOA (RFC 1995 §2: the server's version is not newer), and the zone is not read.  It is made from the
 * apex of the summary (the SOA, with the serial it describes), which the zone in memory would give with the same bytes: the same opening SOA, the OPT of
 * the first message (RFC 5936 §2.2.5, as send_axfr_response()), the RFC 7314 EXPIRE value, the KariDNS extension echo, and the TSIG of the request
 * (RFC 8945 §5.3).  A request without the client's SOA is a FORMERR (RFC 1995 §3), as for a zone in memory.  false: the answer needs the zone (not an IXFR,
 * no apex for the version the directory has, the client is behind): the caller waits for the zone.
 * The element and its apex are valid while a->snap is retained: an apex that is replaced goes to the garbage of a snapshot that is retired at or after
 * a->snap, and the reclaim thread frees garbage only once that snapshot and every older one are drained (gc_reclaim_thread()).  R11: the answer (and
 * the zone's name) is made while the snapshot is retained, and the snapshot is released before it is sent, so a client that does not read holds no
 * snapshot.  The rule: true once the snapshot is released (answered, or the send failed); false only with the snapshot still retained. */
static void xfr_arm_out_limits(const axfr_worker_args_t *a);
static bool axfr_send_up_to_date_from_apex(axfr_worker_args_t *a, tsig_key_t *tsig_key, uint8_t *rcode_out) {
  *rcode_out = 0;
  if (a->qtype != 251 || !a->elem) return false;
  /* Review of 2026-12-11 (R2-1): the apex of a summary is a primary's (the loader's); a secondary or a catalog zone (an expire timer, serve-stale and
   * secondary-stale-max: zone_expiry_state()) must wait for its entry, and send_axfr_response() decides.  The caller comes here only when the element
   * has no entry, so the check below does not fire on that path: what keeps a secondary away today is that it is never without its entry (eviction
   * refuses it, dbreg_evict_locked(); an element of the store is a primary's).  The element itself does not say reliably that it is a secondary
   * (ZDIR_F_TICK shares its bit with ZDIR_F_BGLOAD), so there is no check on it here yet. */
  const zone_db_entry_t *ee = zdir_entry(a->elem);
  if (ee && zone_entry_ticks(ee)) return false;
  rcu_aux_read_lock();
  const bool other_rules = xfr_rules_changed(acquire_config_snapshot());
  rcu_aux_read_unlock();
  if (other_rules) return false;           /* (send_axfr_response() says so) */
  const zdir_apex_t *ap = atomic_load_explicit(&a->elem->apex, memory_order_acquire);
  if (!ap || ap->serial != zdir_serial(a->elem)) return false;
  char zname[DNS_NAME_TEXT_SIZE];
  snprintf(zname, sizeof(zname), "%s", a->elem->name);
  size_t q_offset = 0;
  uint32_t client_serial = 0;
  char cip[INET6_ADDRSTRLEN];
  const int cport = xfr_client_text(&a->client_addr, cip, sizeof(cip));
  /* RFC 5936 §2.1, RFC 1995 §3: a request that is not shaped like an IXFR request (no client SOA among them) is a FORMERR, as for a zone in memory */
  const xfr_shape_t shape = xfr_request_shape(a->req, a->req_len, NULL, &q_offset, &client_serial);
  if (shape != XFR_SHAPE_OK) {
    release_zone_snapshot(a->snap);
    a->snap = NULL;
    xfr_out_count(a->out.transport, XFR_OUT_REJECTED);
    xfr_log_denied(cip, cport, zname, 1, 251, XD_BAD_REQUEST, (uint32_t)shape);
    xfr_arm_out_limits(a);
    axfr_send_error(&a->out, a->req, a->req_len, 1, false, a->send_ede, 0xFFFF, NULL, tsig_key, a->tsig_mac, a->tsig_mac_len, &a->client_addr, a->client_len,
                    &a->server_addr, a->has_server_addr);
    *rcode_out = 1;                        /* (FORMERR, for the response log) */
    return true;
  }
  if (!(client_serial == ap->serial || serial_is_newer(client_serial, ap->serial))) return false;
  uint8_t *res = malloc(65535);
  if (!res) return false;
  edns_info_t req_edns = {0};
  edns_info_t resp_edns = {0};
  bool ext = false;
  if (parse_edns_opt(a->req, a->req_len, (uint16_t)((a->req[4] << 8) | a->req[5]), (uint16_t)((a->req[6] << 8) | a->req[7]),
                     (uint16_t)((a->req[8] << 8) | a->req[9]), (uint16_t)((a->req[10] << 8) | a->req[11]), &req_edns) == 0) {
    resp_edns.present = req_edns.present;
    resp_edns.dnssec_ok = req_edns.dnssec_ok;
    resp_edns.delegation_ext = req_edns.delegation_ext;
    resp_edns.has_keepalive_query = req_edns.has_keepalive_query && a->out.transport == XFR_OVER_TLS;
    if (req_edns.has_karidns_ext && KARIDNS_EXT_VERSION_OK(req_edns.karidns_ext_version) && req_edns.karidns_ext_hash == calc_fnv1a_str(zname)) {
      ext = true;
      resp_edns.present = true;
      resp_edns.has_karidns_ext = true;
      resp_edns.karidns_ext_version = req_edns.karidns_ext_version;
      resp_edns.karidns_ext_hash = req_edns.karidns_ext_hash;
    }
    if (req_edns.has_expire_query) {
      resp_edns.present = true;
      resp_edns.send_expire = true;
      resp_edns.send_expire_value = ap->expire;      /* a primary zone: the SOA's EXPIRE (RFC 7314 §3) */
    }
  }
  axfr_emit_ctx_t ec;
  axfr_ec_start(&ec, res, a->req, q_offset, &a->out, ext, tsig_key, a->tsig_mac, a->tsig_mac_len, &resp_edns, &a->client_addr, a->client_len,
                a->has_server_addr ? &a->server_addr : NULL, a->has_server_addr, zname);
  uint16_t off = ec.offset;
  /* the SOA RR is written from the apex while the snapshot is retained; if it cannot be (false: the caller waits for the zone, with the snapshot still
   * retained, as db_ingest_xfr_await() requires) nothing is sent */
  if (apex_write_soa_rr(res, &off, KARIDNS_AXFR_MSG_LIMIT, zname, ap, &ec.comp_ctx) != 0) {
    free(res);
    return false;
  }
  const uint32_t serial = ap->serial;
  release_zone_snapshot(a->snap);          /* R11: nothing below reads the element or the apex; the send may wait for the client */
  a->snap = NULL;
  ec.offset = off;
  ec.answers = 1;
  xfr_arm_out_limits(a);
  const bool sent = axfr_ec_finish(&ec) == 0;
  if (sent) xfr_out_complete(&a->out);
  xfr_out_count(a->out.transport, sent ? XFR_OUT_DONE : XFR_OUT_ABORTED);
  if (sent)                        /* (a failed send: the client is gone, the connection is closed below) */
    xfr_log_udp_ixfr(cip, cport, zname, client_serial, serial, true, true);
  else
    xfr_log_aborted(cip, cport, zname, "IXFR", &ec);
  dbreg_xfr_note(DBREG_XFR_SUMMARY);
  free(res);
  return true;
}

/* max-transfer-time-out / max-transfer-idle-out (BIND 9.20; 0 = no limit): send_tcp_dns_message() gives the transfer up after the deadline (it bounds
 * every wait for the client, also inside a message, so a client that reads a little at a time cannot stretch a message past it: S-1), and after a
 * wait of the idle time in which the client took nothing (the socket stays non-blocking).  Armed when the first message of the answer is about to go
 * out: the wait for a database zone before it is bounded by transfer-fetch-timeout only (a zone that comes late is still transferred, an answer that
 * it did not come is still sent: RFC 5936 4.1.2). */
static void xfr_arm_out_limits(const axfr_worker_args_t *a) {
  const int64_t until = a->time_out_secs ? dns_mono_ms() + (int64_t)a->time_out_secs * 1000 : 0;
  if (a->out.ops) {
    a->out.ops->limits(a->out.ch, (int64_t)a->idle_out_secs * 1000, until);
    return;
  }
  g_tcp_send_idle_secs = a->idle_out_secs ? a->idle_out_secs : UINT32_MAX;   /* (UINT32_MAX: no limit, each wait is INT_MAX ms) */
  g_tcp_send_deadline_ms = until;
}

/* 0.7 H2: the zone was judged by acl-ceiling alone because its own settings were not known when the request was taken (axfr_worker_args_t.recheck_acl), or (0.8) by those of a version that need not be the
 * one that has come into memory.  Its entry is here now: the zone's own allow-transfer, tsig-key and acl-ceiling (zone_transfer_config(), the settings the dispatch reads for a zone in memory) decide as they would have, with the client's view, address and key of the request. */
static bool xfr_recheck_acl(const axfr_worker_args_t *a, zone_db_entry_t *entry) {
  rcu_aux_read_lock();
  server_config_t *cfg = acquire_config_snapshot();
  zone_config_t member;
  const zone_config_t *zc = cfg ? zone_transfer_config(cfg, entry, &member) : NULL;
  t_xfr_zone_rules = zc ? zone_transfer_rules(cfg, zc, entry->domain, zone_vname(entry)) : 0;
  const xfr_via_t via = { .transport = a->out.transport, .port = xfr_local_port(cfg, a->has_server_addr ? &a->server_addr : NULL, false), .client_cert = xfr_cert_counts(cfg, &a->cert) };
  const bool ok = zc && zone_transfer_acl_allows_in_view(cfg, zc, a->acl_view[0] ? a->acl_view : NULL, a->client_ip, a->has_tsig ? a->tsig_name : NULL, &via);
  release_config_snapshot(cfg);
  rcu_aux_read_unlock();
  return ok;
}

void *axfr_worker_thread(void *arg) {
  dns_thread_name("kd-axfr");

  atomic_fetch_add_explicit(&g_xfers_running, 1, memory_order_relaxed);
  g_out_place = true;
  axfr_worker_args_t *args = (axfr_worker_args_t *)arg;
  t_xfr_rules = args->rules_gen;
  t_xfr_zone_rules = args->zone_rules;
#ifdef KARIDNS_TEST_EVICT
  {
    /* TEST ONLY (karidns-evict, and ./karidns of `make coverage`): the time between the check of the request and the beginning of the transfer (tests/run_reload_transfer_rules_test.sh) */
    const char *const d = getenv("KARIDNS_TEST_XFR_START_MS");
    const long ms = d ? atol(d) : 0;
    const struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };
    if (ms > 0) nanosleep(&ts, NULL);
  }
#endif
  zone_db_entry_t *entry = args->entry;

  tsig_key_t key_val;
  tsig_key_t *pkey = NULL;
  if (args->has_tsig) {
    memset(&key_val, 0, sizeof(key_val));
    key_val.name = args->tsig_name;
    key_val.algorithm = args->tsig_algorithm;
    key_val.secret_decoded_len = args->tsig_secret_decoded_len;
    memcpy(key_val.secret_decoded, args->tsig_secret_decoded, args->tsig_secret_decoded_len);
    pkey = &key_val;
  }
  /* D1a step 7: the zone is not in memory.  An IXFR from a client that is up to date is answered from the summary; for anything else the thread waits
   * (not a worker, holding no read section) until the zone is read; it then holds the entry as the dispatch does (db_ingest_xfr_await(), xfr_entry_hold()).
   * No zone in time: the one error message of RFC 5936 2.2 (SERVFAIL, EDE 14 Not Ready, RFC 8914 4.15; the connection is not just dropped, 4.1.2). */
  bool answered = false;
  uint8_t log_rcode = 0;
  if (!entry && args->refused) {                 /* 0.8: as a zone whose file could not be loaded */
    xfr_log(LOG_LVL_WARNING, args->client_ip, args->client_port, args->qname, "%s request denied: the database zone was refused and has no data (SERVFAIL, Not Ready)", args->qtype == 251 ? "IXFR" : "AXFR");
    release_zone_snapshot(args->snap);
    args->snap = NULL;
    xfr_out_count(args->out.transport, XFR_OUT_REJECTED);
    xfr_arm_out_limits(args);
    axfr_send_error(&args->out, args->req, args->req_len, 2, false, args->send_ede, 14, "Zone not loaded", pkey, args->tsig_mac, args->tsig_mac_len, &args->client_addr,
                    args->client_len, &args->server_addr, args->has_server_addr);
    answered = true;
    log_rcode = 2;
  } else if (!entry && args->elem) {
    if (!args->recheck_acl && axfr_send_up_to_date_from_apex(args, pkey, &log_rcode)) {            /* (an apex that is read before the zone's own ACL is known answers nobody) */
      answered = true;
    } else if (args->await && (entry = args->await(args->elem, args->view_name)) == NULL) {
      xfr_log(LOG_LVL_WARNING, args->client_ip, args->client_port, args->elem->name,
              "%s request failed: the zone data could not be read in time (SERVFAIL, Not Ready)", args->qtype == 251 ? "IXFR" : "AXFR");
      release_zone_snapshot(args->snap);
      args->snap = NULL;
      xfr_out_count(args->out.transport, XFR_OUT_REJECTED);
      xfr_arm_out_limits(args);
      axfr_send_error(&args->out, args->req, args->req_len, 2, false, args->send_ede, 14, "Not Ready", pkey, args->tsig_mac, args->tsig_mac_len, &args->client_addr,
                      args->client_len, &args->server_addr, args->has_server_addr);
      answered = true;
      log_rcode = 2;
    }
  } else if (!entry && args->store_zone[0]) {
    /* 0.7 store S3: a zone of the store that is not in memory: a store thread attaches it (the wait is bounded as for a zone of the registry) */
    if (args->await_zone && (entry = args->await_zone(args->store_zone, args->view_name)) != NULL) {
      /* held by the wait */
    } else {
      xfr_log(LOG_LVL_WARNING, args->client_ip, args->client_port, args->store_zone,
              "%s request failed: the zone data could not be read in time (SERVFAIL, Not Ready)", args->qtype == 251 ? "IXFR" : "AXFR");
      release_zone_snapshot(args->snap);
      args->snap = NULL;
      xfr_out_count(args->out.transport, XFR_OUT_REJECTED);
      xfr_arm_out_limits(args);
      axfr_send_error(&args->out, args->req, args->req_len, 2, false, args->send_ede, 14, "Not Ready", pkey, args->tsig_mac, args->tsig_mac_len, &args->client_addr,
                      args->client_len, &args->server_addr, args->has_server_addr);
      answered = true;
      log_rcode = 2;
    }
  }
  if (!answered && entry && (args->recheck_acl || (!args->entry && args->rules_gen)) && !xfr_recheck_acl(args, entry)) {
    xfr_log(LOG_LVL_WARNING, args->client_ip, args->client_port, args->qname, "%s request refused: the zone's own allow-transfer does not allow the client", args->qtype == 251 ? "IXFR" : "AXFR");
    release_zone_snapshot(args->snap);
    args->snap = NULL;
    xfr_out_count(args->out.transport, XFR_OUT_REJECTED);
    xfr_arm_out_limits(args);
    axfr_send_error(&args->out, args->req, args->req_len, 5, false, args->send_ede, 18, "Query refused due to access control", pkey, args->tsig_mac, args->tsig_mac_len, &args->client_addr,
                    args->client_len, &args->server_addr, args->has_server_addr);
    answered = true;
    log_rcode = 5;
  }
  /* R11: the entry is held (xfr_entry_hold()), and send_axfr_response() pins the version it sends in its own short read section: the snapshot the
   * dispatch retained is not needed any more, and is not kept for the length of the stream (a stalled client would hold back the reclamation of
   * every snapshot retired after it) */
  release_zone_snapshot(args->snap);
  args->snap = NULL;
  if (!answered) {
    xfr_arm_out_limits(args);
    log_rcode = send_axfr_response_in_view(&args->out, args->qname, args->req, args->req_len,   /* (its error answers: FORMERR, REFUSED, SERVFAIL) */
                       pkey, entry, args->acl_view[0] ? args->acl_view : NULL, args->tsig_mac, args->tsig_mac_len,
                       &args->client_addr, args->client_len,
                       args->has_server_addr ? &args->server_addr : NULL, args->has_server_addr);
  }
  g_tcp_send_idle_secs = 0;
  g_tcp_send_deadline_ms = 0;

  rcu_aux_read_lock();                    /* submit_response_log() reads the configuration */
  submit_response_log(LOG_ACT_SENT, args->client_ip, args->client_port, args->qname,
                      args->qclass, args->qtype, log_rcode, args->has_edns, args->dnssec_ok);
  rcu_aux_read_unlock();

  if (args->out.ops) {
    args->out.ops->gone(args->out.ch);
  } else {
    close(args->out.fd);
    dec_tcp_clients();
  }
  OPENSSL_cleanse(args->tsig_secret_decoded, sizeof(args->tsig_secret_decoded));
  if (args->has_tsig) OPENSSL_cleanse(&key_val, sizeof(key_val));
  free(args);
  if (entry) xfr_entry_release(entry);    /* (the last reference frees the entry: a zone removed from the configuration during the stream) */
  xfr_out_leave_place();
  atomic_fetch_sub_explicit(&g_xfers_running, 1, memory_order_relaxed);
  pthread_exit(NULL);
}

int xfr_out_start(const xfr_out_req_t *r) {
  if (!xfr_counter_acquire(&g_xfr_out_active, r->limit)) return XD_QUOTA;
  axfr_worker_args_t *args = malloc(sizeof(*args));
#ifdef KARIDNS_TEST_EVICT
  const int fail = atomic_load_explicit(&g_test_xfr_fail, memory_order_relaxed);
  if (args && fail == XD_NO_MEMORY) {        /* TEST ONLY: as if malloc() had failed */
    free(args);
    args = NULL;
  }
#endif
  if (!args) {
    xfr_counter_release(&g_xfr_out_active);
    return XD_NO_MEMORY;
  }
  const msg_peer_t *const peer = r->peer;
  args->out = r->out;
  strlcpy(args->client_ip, peer->client_ip, sizeof(args->client_ip));
  args->client_port = r->client_port;
  memcpy(&args->client_addr, &peer->client_addr, sizeof(args->client_addr));
  args->client_len = peer->client_len;
  memcpy(&args->server_addr, &peer->server_addr, sizeof(args->server_addr));
  args->server_len = peer->server_len;
  args->has_server_addr = peer->has_server_addr;
  strlcpy(args->qname, r->qname, sizeof(args->qname));
  args->qclass = r->qclass;
  args->qtype = r->qtype;
  args->has_edns = r->has_edns;
  args->dnssec_ok = r->dnssec_ok;
  args->send_ede = r->send_ede;
  args->req_len = r->msg_len > sizeof(args->req) ? sizeof(args->req) : r->msg_len;
  memcpy(args->req, r->msg, args->req_len);
  args->has_tsig = r->key != NULL;
  args->tsig_secret_decoded_len = 0;
  if (r->key) {
    strlcpy(args->tsig_name, r->key->name ? r->key->name : "", sizeof(args->tsig_name));
    strlcpy(args->tsig_algorithm, r->key->algorithm ? r->key->algorithm : "", sizeof(args->tsig_algorithm));
    args->tsig_secret_decoded_len = r->key->secret_decoded_len;
    if (args->tsig_secret_decoded_len > sizeof(args->tsig_secret_decoded)) args->tsig_secret_decoded_len = sizeof(args->tsig_secret_decoded);
    memcpy(args->tsig_secret_decoded, r->key->secret_decoded, args->tsig_secret_decoded_len);
  }
  args->tsig_mac_len = r->req_mac_len;
  if (r->req_mac_len > 0) memcpy(args->tsig_mac, r->req_mac, r->req_mac_len);
  args->entry = r->entry;
  args->elem = r->elem;
  args->await = r->elem ? r->await : NULL;
  strlcpy(args->store_zone, r->store_zone ? r->store_zone : "", sizeof(args->store_zone));
  args->await_zone = r->store_zone ? r->await_zone : NULL;
  args->recheck_acl = r->recheck_acl;
  args->refused = r->refused;
  args->rules_gen = r->rules_gen;
  args->zone_rules = r->zone_rules;
  args->cert = r->cert;
  strlcpy(args->acl_view, r->acl_view ? r->acl_view : "", sizeof(args->acl_view));
  strlcpy(args->view_name, r->view_name ? r->view_name : "", sizeof(args->view_name));
  args->idle_out_secs = r->idle_out_secs;
  args->time_out_secs = r->time_out_secs;
  args->snap = r->snap;
  if (r->entry) xfr_entry_hold(r->entry);    /* R11: a reference and active_axfr (two atomics; the caller's read section keeps the entry alive here) */
  retain_zone_snapshot(args->snap);
  /* the socket stays non-blocking: send_tcp_dns_message() waits with poll() up to the transfer's deadline (S-1; a blocking send that the client keeps feeding a byte at a time would not come back to
   * check it) */

  /* a TCP connection leaves the worker's kqueue before the thread exists, which may close it at once */
  if (r->kq >= 0) {
    struct kevent ev[2];
    EV_SET(&ev[0], r->out.fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    EV_SET(&ev[1], r->out.fd, EVFILT_TIMER, EV_DELETE, 0, 0, NULL);
    kevent(r->kq, ev, 2, NULL, 0, NULL);
  }
  pthread_t t;
  int err;
#ifdef KARIDNS_TEST_EVICT
  if (fail == XD_NO_THREAD) err = EAGAIN;    /* TEST ONLY */
  else
#endif
  err = pthread_create(&t, NULL, axfr_worker_thread, args);
  if (err == 0) {
    pthread_detach(t);
    return 0;
  }
  release_zone_snapshot(args->snap);
  if (r->entry) xfr_entry_release(r->entry);
  OPENSSL_cleanse(args->tsig_secret_decoded, sizeof(args->tsig_secret_decoded));
  free(args);
  xfr_counter_release(&g_xfr_out_active);
  return XD_NO_THREAD;
}
