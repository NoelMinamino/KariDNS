/*
 * tls_place_model.h - part of test_tls_peer.c: every order of the steps with which threads take a link and a place of karidns-tls --role client and let go of them (dns_tls_peer.c tls_peer_take(),
 * tls_peer_give(); dns_tls_link.c link_new(), tls_link_try(), tls_link_put()), while kd-tls gives back links and takes new ones, and karidns-tls dies.
 *
 * It is a model: the steps are written down here a second time, one for each atomic access, and nothing of the real code runs (the stress test in test_tls_peer.c runs that).  One place, so that everybody
 * wants the same one; two threads; two slots for links, so that a slot is used again at once.  Sequentially consistent: what a weaker order of memory does is not seen.
 *
 * What must hold in every state:
 *   - nobody touches the memory or a descriptor of a link that is not mapped, and a slot is filled only when nobody is in it;
 *   - one thread at a time has the place;
 *   - the words of a place are cleared, and a socket is sent for it, only when karidns-tls has nothing of the use before on this link;
 *   - a thread has a link only when kd-tls watches its bells (which can fail: then nobody may have it);
 *   - in the end every slot is free, and nobody has the place.
 * rule: 0 the code as it is; else one rule is left out, and the model has to find that.
 */
enum { PM_AS_IS = 0, PM_LINK_GOES_BACK, PM_USER_FROM_0, PM_NO_LOOK_AT_REL, PM_UNUSED_BEFORE_UNMAP, PM_CUR_IS_A_USER, PM_BEFORE_WATCHED, PM_RULES };

typedef struct {
  struct { uint8_t used, gone, users, mapped, epoch, alive, sock, bye, rel, watched; } l[2];
  int8_t cur;
  uint8_t what, use, epoch;                /* of the place */
  uint8_t kpc, kslot, kepoch, links;       /* kepoch: links to come */
  struct { uint8_t pc, slot, n, rounds, what, use, epoch, mine, dialed; } t[2];
} pm_t;
_Static_assert(sizeof(pm_t) <= 52, "a state is small");

typedef struct {
  pm_t *seen;
  uint8_t *full;
  size_t cap, n;
  pm_t *todo;
  size_t ntodo;
  int rule;
  const char *wrong;
  long ends;
} pm_run_t;

static void pm_add(pm_run_t *r, const pm_t *s) {
  uint64_t h = 1469598103934665603ull;
  const uint8_t *const b = (const uint8_t *)s;
  for (size_t i = 0; i < sizeof(*s); i++) h = (h ^ b[i]) * 1099511628211ull;
  size_t at = (h ^ h >> 29) % r->cap;
  while (r->full[at]) {
    if (memcmp(&r->seen[at], s, sizeof(*s)) == 0) return;
    at = (at + 1) % r->cap;
  }
  if (r->n * 4 > r->cap * 3) {
    r->wrong = "more states than there is room for";
    return;
  }
  r->full[at] = 1;
  r->seen[at] = *s;
  r->n++;
  r->todo[r->ntodo++] = *s;
}
#define PM_MUST(c, what_) do { if (!(c)) { r->wrong = (what_); return; } } while (0)

/* One user less: the caller goes on at pc `last` when it was the last one */
static bool pm_put(pm_t *s, int slot) { return --s->l[slot].users == 0; }

static void pm_thread(pm_run_t *r, pm_t s, int i) {
#define T s.t[i]
#define L s.l[T.slot]
  switch (T.pc) {
    case 0:                                /* g_cur */
      if (s.cur < 0) T.pc = 20;
      else T.slot = (uint8_t)s.cur, T.pc = 1;
      break;
    case 1:                                /* tls_link_try() */
      T.n = L.users;
      T.pc = T.n || r->rule == PM_USER_FROM_0 ? 2 : 20;
      if (r->rule == PM_CUR_IS_A_USER) T.pc = 3;
      break;
    case 2:
      if (L.users != T.n) { T.n = L.users; T.pc = T.n || r->rule == PM_USER_FROM_0 ? 2 : 20; }
      else L.users++, T.pc = 3;
      break;
    case 3: T.pc = L.gone ? 12 : 4; break;
    case 4:                                /* the state of the place */
      PM_MUST(L.watched || r->rule == PM_CUR_IS_A_USER, "a thread has a link whose bells nobody watches");
      T.what = s.what, T.use = s.use, T.epoch = s.epoch;
      T.pc = s.what == 1 || (s.epoch > L.epoch && r->rule != PM_LINK_GOES_BACK) ? 12 : 5;
      break;
    case 5:                                /* rel */
      PM_MUST(L.mapped, "rel is read on a link that is not there");
      T.pc = T.what == 2 && T.epoch == L.epoch && L.rel != T.use && r->rule != PM_NO_LOOK_AT_REL ? 12 : 6;
      break;
    case 6:
      if (s.what != T.what || s.use != T.use || s.epoch != T.epoch) { T.pc = 12; break; }
      s.what = 1, s.use = T.mine = (uint8_t)(T.use + 1), s.epoch = L.epoch, T.pc = 7;
      break;
    case 7:                                /* the words */
      PM_MUST(L.mapped, "the words of a link that is not there are cleared");
      PM_MUST(L.sock == 0, "the words of a place that karidns-tls still uses are cleared");
      PM_MUST(s.what == 1 && s.use == T.mine, "two threads have the place");
      L.bye = L.rel = 0, T.pc = 8;
      break;
    case 8: {                              /* the socket is handed over; or the channel is full, or karidns-tls is dead */
      PM_MUST(L.mapped && L.sock == 0, "a socket for a place that is in use");
      pm_t f = s;
      f.t[i].dialed = 0, f.t[i].pc = 9;
      pm_add(r, &f);
      if (!L.alive) return;
      L.sock = T.mine, T.dialed = 1, T.pc = 9;
      break;
    }
    case 9:                                /* reads */
      PM_MUST(L.mapped, "a link that is not there is read");
      PM_MUST(s.what == 1 && s.use == T.mine, "two threads have the place");
      T.pc = 10;
      break;
    case 10:                               /* tls_peer_give() */
      PM_MUST(s.what == 1 && s.use == T.mine, "a thread gives back what another one has");
      s.what = T.dialed ? 2 : 0;
      T.pc = T.dialed ? 11 : 12;
      break;
    case 11:
      PM_MUST(L.mapped, "bye on a link that is not there");
      L.bye = T.mine;
      T.pc = 12;
      break;
    case 12:                               /* tls_link_put() */
      if (r->rule == PM_CUR_IS_A_USER) { T.pc = 20; break; }
      T.pc = pm_put(&s, T.slot) ? 13 : 20;
      break;
    case 13:
      if (r->rule == PM_UNUSED_BEFORE_UNMAP) L.used = 0;
      else L.mapped = 0;
      T.pc = 14;
      break;
    case 14:
      if (r->rule == PM_UNUSED_BEFORE_UNMAP) L.mapped = 0;
      else L.used = 0;
      T.pc = 20;
      break;
    default:                               /* the next round */
      if (T.rounds == 0) return;
      T.rounds--;
      memset(&T, 0, offsetof(pm_t, t[0].rounds) - offsetof(pm_t, t[0].pc));
      T.what = T.use = T.epoch = T.mine = T.dialed = 0;
      break;
  }
  pm_add(r, &s);
#undef T
#undef L
}

static void pm_kd_tls(pm_run_t *r, pm_t s) {
#define L s.l[s.kslot]
  switch (s.kpc) {
    case 0:                                /* link_new(); a link that finds no slot is refused, and comes again */
      if (s.kepoch == 0) return;
      for (s.kslot = 0; s.kslot < 2 && L.used; s.kslot++) {}
      if (s.kslot == 2) return;
      L.used = 1, s.kpc = 1;
      break;
    case 1:
      PM_MUST(L.users == 0 && !L.mapped, "a slot is filled that somebody is in");
      memset(&L, 0, sizeof(L));
      s.links++;
      L.used = L.mapped = L.alive = 1, L.epoch = s.links, s.kepoch--, s.kpc = 2;
      L.gone = r->rule != PM_BEFORE_WATCHED;
      break;
    case 2: L.users = 1, s.kpc = 9; break;
    case 9: {                              /* link_watch(), which can fail: the link is let go, and was never anybody's */
      pm_t f = s;
      f.l[f.kslot].alive = 0, f.kpc = 6;
      pm_add(r, &f);
      L.watched = 1, s.kpc = 10;
      break;
    }
    case 10: L.gone = 0, s.kpc = 3; break;      /* tls_peers_link() */
    case 3: s.cur = (int8_t)s.kslot, s.kpc = 4; break;
    case 4: s.cur = -1, s.kpc = 5; break;  /* tls_peers_down() */
    case 5: L.gone = 1, L.alive = 0, s.kpc = 6; break;
    case 6: s.kpc = pm_put(&s, s.kslot) ? 7 : 0; break;
    case 7:
      if (r->rule == PM_UNUSED_BEFORE_UNMAP) L.used = 0;
      else L.mapped = 0;
      s.kpc = 8;
      break;
    default:
      if (r->rule == PM_UNUSED_BEFORE_UNMAP) L.mapped = 0;
      else L.used = 0;
      s.kpc = 0;
      break;
  }
  pm_add(r, &s);
#undef L
}

/* karidns-tls on each link: gives back what was left, or dies */
static void pm_karidns_tls(pm_run_t *r, const pm_t *at) {
  for (int i = 0; i < 2; i++) {
    if (!at->l[i].alive) continue;
    pm_t s = *at;
    s.l[i].alive = 0;
    pm_add(r, &s);
    if (!at->l[i].sock || at->l[i].bye != at->l[i].sock) continue;
    s = *at;
    s.l[i].rel = s.l[i].sock;
    s.l[i].sock = 0;
    pm_add(r, &s);
  }
}

/* A place whose socket was lost: its thread says that it leaves (bye) and rings when karidns-tls has said that it sleeps; karidns-tls looks for such places (lost_places()), says that it sleeps, looks for
 * work once more (tls_pf_work()) and sleeps, without a limit when nothing else is there.  Every order of the two.  looks: tls_pf_work() knows such places.  false: it sleeps for ever */
static bool pm_sleep(bool looks, int thread, int tls, bool bye, bool wait, bool bell) {
  bool ok = true, moved = false;
  if (thread == 0) moved = true, ok = pm_sleep(looks, 1, tls, true, wait, bell);
  else if (thread == 1) moved = true, ok = wait ? pm_sleep(looks, 2, tls, bye, false, true) : pm_sleep(looks, 2, tls, bye, wait, bell);
  if (!ok) return false;
  switch (tls) {
    case 0: return bye || pm_sleep(looks, thread, 1, bye, wait, bell);      /* seen: the place is given back */
    case 1: return pm_sleep(looks, thread, 2, bye, true, bell);
    case 2: return pm_sleep(looks, thread, looks && bye ? 0 : 3, bye, wait, bell);
    default: return bell ? pm_sleep(looks, thread, 0, bye, false, false) : moved;      /* nobody will ring any more: moved says whether somebody still can */
  }
}

/* The number of states, 0: something is wrong (*why) */
static size_t pm_all(int rule, int links, int rounds, const char **why) {
  pm_run_t r = { .cap = 1u << 23, .rule = rule };
  r.seen = malloc(r.cap * sizeof(pm_t));
  r.full = calloc(r.cap, 1);
  r.todo = malloc(r.cap * sizeof(pm_t));
  if (!r.seen || !r.full || !r.todo) abort();
  pm_t s;
  memset(&s, 0, sizeof(s));
  s.cur = -1;
  s.kepoch = (uint8_t)links;
  for (int i = 0; i < 2; i++) s.t[i].pc = 20, s.t[i].rounds = (uint8_t)rounds;
  pm_add(&r, &s);
  while (r.ntodo > 0 && !r.wrong) {
    s = r.todo[--r.ntodo];
    const bool over = s.kpc == 0 && s.kepoch == 0 && s.t[0].pc == 20 && s.t[1].pc == 20 && s.t[0].rounds == 0 && s.t[1].rounds == 0;
    if (over) {
      r.ends++;
      if (s.l[0].used || s.l[1].used || s.l[0].mapped || s.l[1].mapped || s.what == 1) r.wrong = "something is left in the end";
      continue;
    }
    for (int i = 0; i < 2 && !r.wrong; i++) pm_thread(&r, s, i);
    if (!r.wrong) pm_kd_tls(&r, s);
    if (!r.wrong) pm_karidns_tls(&r, &s);
  }
  if (!r.wrong && r.ends == 0) r.wrong = "it never ends";
  *why = r.wrong;
  free(r.seen);
  free(r.full);
  free(r.todo);
  return r.wrong ? 0 : r.n;
}
