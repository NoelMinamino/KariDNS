/* dns_tls_msg.c - see dns_tls_msg.h */
#include "dns_tls_msg.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <syslog.h>
#include <unistd.h>
#include "dns_cidr.h"
#include "dns_db_store.h"
#include "dns_dynamic_update.h"
#include "dns_log.h"
#include "dns_msg_serve.h"
#include "dns_spin.h"
#include "dns_store_status.h"
#include "dns_thread_name.h"
#include "dns_tls_link.h"
#include "dns_tls_peer.h"
#include "dns_tls_xfer.h"

#define QUERIES 64                         /* of a turn: then the queries that waited, and the new connections */
#define BELL_EVERY 16                      /* answers: karidns-tls begins with the first ones while the others are made */
#define ACCEPTS 16
#define EVENTS 64
/* A flood of connections must not take the thread, nor a CPU: at most so many in a window, then the listeners rest until it is over and the kernel's queue and its SYN cookies do the rest */
#define INTAKE_MS 10
#define INTAKE_TAKEN 100
#define INTAKE_REFUSED 500
#define WAITS_SMALL 1024                   /* places for queries that wait for their zone, by the size of the message */
#define WAITS_LARGE 8
#define WAITS_LARGE_CONN 2                 /* of one connection: a few large queries must not take the places of everybody else's */
#define SMALL 512
#define UPDATES_MAX 64                     /* updates that wait or run (dns_tls_msg.h) */
#define UPDATES_CONN 4
#ifdef KARIDNS_UNIT_TEST
_Atomic int64_t g_tls_test_update_wait_ms = 120000;
void (*g_tls_test_update_starts)(const tls_back_t *b, const tls_query_t *q);
#define UPDATE_WAIT_MS atomic_load_explicit(&g_tls_test_update_wait_ms, memory_order_relaxed)
#else
#define UPDATE_WAIT_MS 120000
#endif
#define UPDATE_NO 2048                     /* octets of the answer that says that it was not done: a header, a question, an OPT and a TSIG RR */
#define BAD_MS 1000
#define SAID_MS 60000
#define KQ_TRIES 10
#define PARENT_UDATA ((void *)(uintptr_t)1001)
#define LISTENER_UDATA ((void *)(uintptr_t)1002)
#define TLS_LATE_IDENT 0x746c736cu         /* "tlsl": EVFILT_USER: an asynchronous thread has answered */

/* A query that waits for its zone, with its message */
typedef struct {
  msg_state_t st;                          /* st.slot, st.slot_gen: this place, for the park table */
  tls_query_t q;
  uint8_t *msg;                            /* SMALL or TLS_FRAME_MAX octets, always the same ones */
  uint16_t len;
  bool used;
  uint32_t next_free;                      /* index + 1 */
} place_t;

typedef struct {                           /* by slot, beside its tls_slot_t */
  msg_peer_t peer;
  uint32_t nwait, nlarge;                  /* places, and how many of them are large ones */
  uint32_t nupdate;                        /* updates that wait or run */
} client_t;

/* What a transfer thread has of a channel.  The thread writes nothing here, and kd-tls only while no thread has the channel (tls_xfers_free()) */
typedef struct {
  tls_xout_t *x;
  tls_link_t *link;                        /* a user of it for as long as the thread runs */
  int kq;                                  /* made at the start and kept: the bell of the channel of every link that is there, and EVFILT_USER for the stop */
} way_t;

/* An UPDATE that may be done and waits for its turn */
typedef struct update {
  struct update *next;
  async_io_task_t task;
  tls_query_t q;
  int64_t since_ms;
  uint16_t nno;
  uint8_t no[UPDATE_NO];                   /* "it was not done", signed when the request was */
} update_t;

/* One of the two processes karidns-tls, as this thread sees it */
typedef struct {
  tls_end_t *e;
  tls_link_t *link;                        /* NULL: it does not run (or not yet) */
  bool bad;                                /* there is a link that is of no use, until the manager says that it is gone */
  uint32_t bad_epoch;                      /* which one (0: its number was lost with it) */
  tls_broken_t bad_why;
  int64_t bad_ms;
} end_t;

typedef struct {
  worker_ctx_t *ctx;
  int kq;
  end_t srv, cli;                          /* for the clients of the listeners; for our connections to primaries and NOTIFY targets */
  int64_t cli_ms;                          /* when the places of cli were looked at last (tls_peers_tick()) */
  uint32_t cli_tick;
  _Atomic uint64_t *late_wakes;            /* where tls_sleep() counts for this thread */
  tls_back_t b;
  tls_slot_t *slot;
  client_t *cl;
  uint32_t nslot, active;
  tls_sleeper_t sleeper;
  _Atomic uint32_t no_wait;                /* the wait word while there is no link */
  msg_env_t env;
  park_table_t park;
  bool park_on, blackhole_on;
  place_t *place;
  uint32_t free_small, free_large;         /* index + 1 */
  tls_late_t *late;                        /* answers of the asynchronous threads, oldest first */
  update_t *update_free, *update;          /* the updates that wait, oldest first */
  uint32_t nupdate;                        /* those, and the one that runs */
  bool update_runs, update_orphan;         /* one runs; and its connection is gone */
  uint32_t update_slot;
  tls_xfers_t x;                           /* the zone transfers */
  way_t way[TLS_XFER_CHANNELS];
  uint32_t x_tick;
  const tls_query_t *asks;                 /* for xfer_channel(): the query that msg_serve() looks at, */
  int taken_way;                           /* and the channel that it was given; -1: none */
  bool knock;                              /* a listener has clients */
  bool resting;                            /* the listeners are off until the window is over */
  int next_listener;                       /* who is asked first in the next turn */
  int64_t full_said_ms;                    /* when it was said last that there is no descriptor for a client (0: never) */
  int64_t many_said_ms;                    /* the same: tls-clients are connected */
  int64_t window_ms;
  unsigned taken, refused;                 /* in this window */
  uint8_t buf[TLS_FRAME_MAX];              /* the message from the link */
} srv_t;

/* ---- the asynchronous threads give their answers back ---- */

static _Atomic(tls_late_t *) g_late;       /* newest first */
static _Atomic int g_late_kq = -1;

void tls_late_give(tls_late_t *l, const uint8_t *msg, size_t len) {
  l->msg = msg && len > 0 ? malloc(len) : NULL;
  l->len = l->msg ? len : 0;
  if (l->msg) memcpy(l->msg, msg, len);
  tls_late_t *top = atomic_load_explicit(&g_late, memory_order_relaxed);
  do l->next = top; while (!atomic_compare_exchange_weak_explicit(&g_late, &top, l, memory_order_release, memory_order_relaxed));      /* release: with the exchange in late_take() */
  struct kevent ev;
  EV_SET(&ev, TLS_LATE_IDENT, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
  (void)kevent(atomic_load_explicit(&g_late_kq, memory_order_acquire), &ev, 1, NULL, 0, NULL);
}

static void late_free(tls_late_t *l) {
  free(l->msg);
  free(l);
}

/* The new ones behind those that wait for room */
static void late_take(srv_t *s) {
  if (!atomic_load_explicit(&g_late, memory_order_relaxed)) return;
  tls_late_t *l = atomic_exchange_explicit(&g_late, NULL, memory_order_acquire), *in_order = NULL, **end = &s->late;
  while (l) {
    tls_late_t *const next = l->next;
    if (l->update) {                       /* the next one can start, whether or not there is room for this answer */
      if (!s->update_orphan) s->cl[s->update_slot].nupdate--;
      s->update_runs = false;
      s->nupdate--;
    }
    l->next = in_order;
    in_order = l;
    l = next;
  }
  while (*end) end = &(*end)->next;
  *end = in_order;
}

/* ---- queries that wait for their zone ---- */

static bool places_init(srv_t *s) {
  uint8_t *const m = calloc(1, (size_t)WAITS_SMALL * SMALL + (size_t)WAITS_LARGE * TLS_FRAME_MAX);      /* (a page is touched when a message lies there) */
  s->place = calloc(WAITS_SMALL + WAITS_LARGE, sizeof(place_t));
  if (!m || !s->place) return false;       /* (the thread does not start, and the server does not either) */
  for (uint32_t i = WAITS_SMALL + WAITS_LARGE; i-- > 0;) {
    const bool large = i >= WAITS_SMALL;
    uint32_t *const list = large ? &s->free_large : &s->free_small;
    s->place[i].msg = large ? m + (size_t)WAITS_SMALL * SMALL + (size_t)(i - WAITS_SMALL) * TLS_FRAME_MAX : m + (size_t)i * SMALL;
    s->place[i].st.slot = i;
    s->place[i].next_free = *list;
    *list = i + 1;
  }
  return true;
}

/* A place for a message of len octets from the client in slot, not taken yet.  NULL: none is free for it */
static place_t *place_look(const srv_t *s, uint32_t len, uint32_t slot) {
  const uint32_t i = len <= SMALL ? s->free_small : s->cl[slot].nlarge < WAITS_LARGE_CONN ? s->free_large : 0;
  return i ? &s->place[i - 1] : NULL;
}

static uint32_t *place_list(srv_t *s, const place_t *w) { return w->st.slot < WAITS_SMALL ? &s->free_small : &s->free_large; }

static void place_keep(srv_t *s, place_t *w, const tls_query_t *q, const uint8_t *msg, uint32_t len) {
  *place_list(s, w) = w->next_free;
  w->q = *q;
  memcpy(w->msg, msg, len);
  w->len = (uint16_t)len;
  w->used = true;
  s->cl[q->slot].nwait++;
  s->cl[q->slot].nlarge += len > SMALL;
}

/* The query of the place is over (or its connection); a wake-up that is on its way finds another generation */
static void place_free(srv_t *s, place_t *w) {
  if (w->st.parked) (void)park_cancel_msg(&s->park, w->st.park_idx, w->st.park_gen);
  w->st.parked = false;
  msg_state_reset(&w->st);
  w->st.slot_gen++;
  w->used = false;
  w->next_free = *place_list(s, w);
  *place_list(s, w) = w->st.slot + 1;
  s->cl[w->q.slot].nwait--;
  s->cl[w->q.slot].nlarge -= w->len > SMALL;
}

/* options { blackhole } (dns_server_core.c blackhole_drops()) */
static bool blackholed(srv_t *s, const struct sockaddr_storage *sa) {
  bool drop = false;
  rcu_reader_enter(s->ctx);
  server_config_t *const c = acquire_config_snapshot();
  if (c && c->blackhole) {
    aml_subject_t subj;
    aml_subject_from_sockaddr(&subj, sa, NULL);
    drop = aml_allows(c->blackhole, &subj);
  }
  release_config_snapshot(c);
  rcu_reader_exit(s->ctx);
  return drop;
}

/* ---- updates that wait for their turn ---- */

static bool updates_init(srv_t *s) {
  update_t *const u = calloc(UPDATES_MAX, sizeof(*u));
  for (int i = 0; u && i < UPDATES_MAX; i++) {
    u[i].next = s->update_free;
    s->update_free = &u[i];
  }
  return u != NULL;
}

static void update_put_back(srv_t *s, update_t *u) {
  free(u->task.req_buf);
  u->task.req_buf = NULL;
  u->next = s->update_free;
  s->update_free = u;
}

/* The request is behind all that wait.  no: the answer for the case that it is not done */
static void update_wait(srv_t *s, const tls_query_t *q, const async_io_task_t *task, const uint8_t *no, size_t nno, int64_t now) {
  update_t *const u = s->update_free, **end = &s->update;
  s->update_free = u->next;
  u->next = NULL;
  u->task = *task;
  u->q = *q;
  u->since_ms = now;
  u->nno = (uint16_t)nno;
  memcpy(u->no, no, nno);
  while (*end) end = &(*end)->next;
  *end = u;
  s->nupdate++;
  s->cl[q->slot].nupdate++;
  (void)tls_back_renew(&s->b, q);          /* (it may have waited for its zone before) */
}

/* The oldest one is not done.  false: there is no room for the answer yet */
static bool update_refuse(srv_t *s, const char *why) {
  update_t *const u = s->update;
  if (!tls_back_end(&s->b, &u->q, u->no, u->nno)) return false;
  char zn[DNS_NAME_TEXT_SIZE];
  logev_name_text(u->task.qname, zn, sizeof(zn));
  logev_post(LOGC_UPDATE, LOG_LVL_WARNING, u->task.client_ip, u->task.client_port, "updating zone '%s/IN': update failed: %s (SERVFAIL)", zn, why);
  atomic_fetch_add_explicit(&g_tls_srv.shm->updates_refused, 1, memory_order_relaxed);
  s->update = u->next;
  s->nupdate--;
  s->cl[u->q.slot].nupdate--;
  update_put_back(s, u);
  return true;
}

/* Those whose time is up, and the next one's turn */
static void updates(srv_t *s, int64_t now) {
  while (s->update && now - s->update->since_ms >= UPDATE_WAIT_MS && update_refuse(s, "it waited too long for its turn")) {
  }
  while (s->update && !s->update_runs) {
    update_t *const u = s->update;
    tls_late_t *const l = calloc(1, sizeof(*l));
    if (l) {
      l->q = u->q;
      l->update = true;
      u->task.tls = l;
      (void)tls_back_renew(&s->b, &u->q);
    }
#ifdef KARIDNS_UNIT_TEST
    if (l && g_tls_test_update_starts) g_tls_test_update_starts(&s->b, &u->q);
#endif
    if (l && enqueue_async_io_task(&u->task) == ASYNC_ADMIT_OK) {      /* (it has the copy of the message now) */
      s->update_runs = true;
      s->update_orphan = false;
      s->update_slot = u->q.slot;
      s->update = u->next;
      u->task.req_buf = NULL;
      update_put_back(s, u);
      return;
    }
    free(l);
    if (!update_refuse(s, "the asynchronous threads take no more")) return;
  }
}

/* The connection of slot is over: nothing of it waits any more.  An update that runs is finished */
static void client_gone(srv_t *s, uint32_t slot) {
  for (uint32_t i = 0; s->cl[slot].nwait > 0 && i < WAITS_SMALL + WAITS_LARGE; i++) {
    if (s->place[i].used && s->place[i].q.slot == slot) place_free(s, &s->place[i]);
  }
  if (s->cl[slot].nupdate == 0) return;
  for (update_t **p = &s->update; *p;) {
    update_t *const u = *p;
    if (u->q.slot != slot) {
      p = &u->next;
      continue;
    }
    *p = u->next;
    s->nupdate--;
    update_put_back(s, u);
  }
  if (s->update_runs && s->update_slot == slot) s->update_orphan = true;
  s->cl[slot].nupdate = 0;
}

/* ---- zone transfers ---- */

static void way_limits(void *ch, int64_t idle_ms, int64_t until) { tls_x_limits(((way_t *)ch)->x, idle_ms, until, dns_mono_ms()); }
static const char *way_room(void *ch, size_t len) {
  tls_xout_t *const x = ((way_t *)ch)->x;
  return tls_x_room(x, len) ? NULL : x->why;
}
static const char *way_send(void *ch, const uint8_t *msg, size_t len) {
  tls_xout_t *const x = ((way_t *)ch)->x;
  return tls_x_send(x, msg, len) ? NULL : x->why;
}
static void way_complete(void *ch) { tls_x_finish(((way_t *)ch)->x, true); }

#ifdef KARIDNS_UNIT_TEST
void (*g_tls_test_way_ends)(void);         /* a transfer thread that is about to let go of its link */
#endif
static void way_gone(void *ch) {
  tls_xout_t *const x = ((way_t *)ch)->x;
  tls_link_t *const l = ((way_t *)ch)->link;
  if (atomic_load_explicit(&x->said, memory_order_relaxed) == 0) tls_x_finish(x, false);      /* (our own word: this thread has not said how it ended) */
#ifdef KARIDNS_UNIT_TEST
  if (g_tls_test_way_ends) g_tls_test_way_ends();
#endif
  atomic_fetch_sub_explicit(&g_tls_transfers, 1, memory_order_relaxed);
  tls_x_gone(x);                           /* from here on *ch may belong to another one */
  tls_link_put(l);
}
static const xfr_out_ops_t k_way = { way_limits, way_room, way_send, way_complete, way_gone };

/* msg_env_t.xfr_channel.  The words of the channel are 0 before the thread starts, and XFER is written after that (query()): when no thread can be started karidns-tls has heard nothing, and the client
 * gets an ordinary answer */
static bool xfer_channel(void *arg, xfr_out_t *out) {
  srv_t *const s = arg;
  const int i = tls_xfers_free(&s->x);
  if (i < 0) return false;
  way_t *const w = &s->way[i];
  w->x = tls_xfers_take(&s->x, i, s->asks->slot, s->asks->gen);
  w->link = tls_link_get(s->srv.link);
  tls_sleeper_init(&w->x->sleeper, w->kq, s->srv.link->fd[TLS_LINK_XBELL + i], &w->x->m->wait.v, &g_tls_srv.shm->late_wakes);
  w->x->t_wait = &s->srv.link->mem->t_wait.v;
  w->x->t_bell = s->srv.link->fd[TLS_LINK_PEER_BELL];
  atomic_fetch_add_explicit(&g_tls_transfers, 1, memory_order_relaxed);
  out->ops = &k_way;
  out->ch = w;
  s->taken_way = i;
  return true;
}

/* The thread runs: karidns-tls hears of the channel, which ends the query.  false: no room for that (cannot be: as for an answer) */
static bool xfer_say(srv_t *s, const tls_query_t *q) {
  const int i = s->taken_way, r = tls_back_xfer(&s->b, q, (uint32_t)i, s->way[i].x->use);
  if (r > 0) tls_xfers_named(&s->x, i);
  else tls_xfers_unnamed(&s->x, i, true);
  return r >= 0;                           /* (0: its connection is gone) */
}

/* It was not started */
static void xfer_not(srv_t *s) {
  atomic_fetch_sub_explicit(&g_tls_transfers, 1, memory_order_relaxed);
  tls_xfers_unnamed(&s->x, s->taken_way, false);
  tls_link_put(s->way[s->taken_way].link);
}

/* The kqueues of the threads that wait for karidns-tls: one for each transfer to a secondary, and one for each place towards a primary or a NOTIFY target (dns_tls_peer.h) */
static bool ways_init(srv_t *s) {
  const uint32_t nx = s->srv.e ? g_tls_srv.n : 0, np = s->cli.e ? g_tls_cli.n : 0;
  tls_xfers_init(&s->x);
  s->x.n = nx;
  for (uint32_t i = 0; i < nx + np; i++) {
    struct kevent ev;
    EV_SET(&ev, 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
    const int kq = kqueue();
    if (kq < 0 || kevent(kq, &ev, 1, NULL, 0, NULL) != 0) return false;
    if (i < nx) s->way[i].kq = kq;
    else tls_peers_kq(i - nx, kq);
  }
  return true;
}

/* ---- the link ---- */

/* The thread uses the link no more.  Its connections are over; what the asynchronous threads still answer for them is dropped (tls_back_end()), and the transfer threads are told to end */
static void link_leave(srv_t *s, end_t *x) {
  if (x == &s->cli) {
    tls_peers_down(x->link);
  } else {
    tls_xfers_down(&s->x);
    for (uint32_t i = 0; i < s->nslot; i++) client_gone(s, i);
    tls_back_down(&s->b);
    tls_sleeper_init(&s->sleeper, s->kq, -1, &s->no_wait, s->late_wakes);
  }
  tls_link_put(x->link);                   /* (closes the bell, which takes it off the kqueue) */
  x->link = NULL;
}

/* The manager is asked for another karidns-tls, until it says that this one is gone */
static void link_useless(end_t *x, uint32_t epoch, tls_broken_t why, int64_t now) {
  x->bad = true;
  x->bad_epoch = epoch;
  x->bad_why = why;
  x->bad_ms = now;
  tls_link_bad(x->e, epoch, why);
}

/* karidns-tls broke the rules (tls.link.broken has been logged): the manager is asked to kill it, and the clients go elsewhere until the next one runs */
static void link_broken(srv_t *s, end_t *x, tls_broken_t why, int64_t now) {
  const uint32_t epoch = x->link->epoch;
  link_leave(s, x);
  link_useless(x, epoch, why, now);
}

static void listeners(srv_t *s, bool on);

/* The bells of a new link: that of this thread (the client role has nothing to say to it), and one for each transfer channel or place (a thread of an older link may still sleep there: it is woken for
 * its own only) */
static bool link_watch(const srv_t *s, const end_t *x, const tls_link_t *l) {
  const bool cli = x == &s->cli;
  for (int i = cli ? 0 : -1; i < (int)x->e->n; i++) {
    struct kevent ev;
    EV_SET(&ev, l->fd[i < 0 ? (int)TLS_LINK_BELL : (int)TLS_LINK_XBELL + i], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
    if (kevent(i < 0 ? s->kq : cli ? tls_peers_kq_of((uint32_t)i) : s->way[i].kq, &ev, 1, NULL, 0, NULL) != 0) return false;
  }
  return true;
}

static void link_messages(srv_t *s, end_t *x, int64_t now) {
  tls_link_t *l = NULL;
  uint32_t epoch = 0;
  int r;
  for (int i = 0; i < 16 && (r = tls_link_recv(x->e, &l, &epoch)) != -1; i++) {      /* (a socket that has nothing but errors does not keep the thread) */
    if (r == TLS_CTL_DOWN) {
      if (x->link && x->link->epoch == epoch) link_leave(s, x);
      if (x->bad && (x->bad_epoch == epoch || x->bad_epoch == 0)) x->bad = false;
      continue;
    }
    if (r == TLS_CTL_LISTENER) {
      if (!s->resting) listeners(s, true); /* (else with the next window) */
      continue;
    }
    if (x->link) link_leave(s, x);         /* (a link comes, or was lost, when the one before is over: the word about that was lost) */
    if (r != TLS_CTL_LINK) {
      link_useless(x, 0, TLS_LINK_LOST, now);
      continue;
    }
    x->bad = false;
    if (!link_watch(s, x, l)) {
      syslog(LOG_ERR, "[TLS] (tls.link.lost) the bells of karidns-tls cannot be watched: %m.  No %s until this works; karidns-tls is started again and tried anew", x->e->what);
      link_useless(x, l->epoch, TLS_LINK_LOST, now);
      tls_link_put(l);
      continue;
    }
    x->link = l;
    if (x == &s->cli) {
      tls_peers_link(l);
      continue;
    }
    tls_sleeper_init(&s->sleeper, s->kq, l->fd[TLS_LINK_BELL], &l->mem->b_wait.v, s->late_wakes);
    tls_back_link(&s->b, l->mem, l->epoch, now);
    tls_xfers_link(&s->x, l->mem, l->epoch);
  }
}

/* Does karidns-tls --role client give back the places that it owes?  Once a second while it runs, whether or not anybody uses one: a thread that takes one does not say so here */
static void peers_tick(srv_t *s, int64_t now) {
  if (!s->cli.link || now - s->cli_ms < TLS_TICK_MS) return;
  s->cli_ms = now;
  const tls_broken_t bad = tls_peers_tick(s->cli.link, ++s->cli_tick);
  if (bad == TLS_OK) return;
  atomic_fetch_add_explicit(&g_tls_cli.shm->link_broken, 1, memory_order_relaxed);
  syslog(LOG_ERR, "[TLS] (tls.link.broken) karidns-tls (for primaries and NOTIFY targets) broke the rules of its link to the server: %s; it is stopped and started again", tls_broken_text(bad));
  link_broken(s, &s->cli, bad, now);
}

/* Again every second: the manager does not know yet, or has not killed it yet */
static void bad_again(end_t *x, int64_t now) {
  if (!x->bad || now - x->bad_ms < BAD_MS) return;
  x->bad_ms = now;
  tls_link_bad(x->e, x->bad_epoch, x->bad_why);
}

static void ring_bell(srv_t *s, uint32_t bit) {
  if (s->srv.link) tls_bell(&s->srv.link->mem->t_wait.v, bit, &s->srv.link->mem->b_rings, s->srv.link->fd[TLS_LINK_PEER_BELL]);
}

/* ---- queries ---- */

/* The query goes to an asynchronous thread (forward and program zones).  Not taken: nothing is answered, as a worker answers nothing then */
static void give_away(srv_t *s, const tls_query_t *q, async_io_task_t *task) {
  tls_late_t *const l = calloc(1, sizeof(*l));
  int enq = ASYNC_ADMIT_FULL;
  if (l) {
    l->q = *q;
    task->tls = l;
    enq = enqueue_async_io_task(task);
    if (enq == ASYNC_ADMIT_OK) return;
  }
  release_zone_snapshot(task->snap);
  free(task->req_buf);
  free(l);
  async_drop_note(enq, -1);
  (void)tls_back_end(&s->b, q, NULL, 0);
}

/* One message, for the first time (w->used is false: w is the place that it would take, NULL: there is none) or after it waited (w->used) */
static void query(srv_t *s, const tls_query_t *q, place_t *w, uint8_t *msg, uint32_t len) {
  msg_state_t none = { .slot = UINT32_MAX };
  msg_state_t *const st = w ? &w->st : &none;
  const bool again = w && w->used;
  async_io_task_t task;                    /* (written for MSG_TAKEN only) */
  int alen = 0;
  if (!again) msg_state_reset(st);
  st->parked = false;
  s->env.update_room = s->nupdate < UPDATES_MAX && s->cl[q->slot].nupdate < UPDATES_CONN;
  s->env.tls_version = s->slot[q->slot].version;
  s->env.tls_dot = s->slot[q->slot].flags & TLS_READY_ALPN_DOT;
  s->env.cert = (xfr_cert_t){ .shown = s->slot[q->slot].flags & TLS_READY_CLIENT_CERT, .set = s->slot[q->slot].set, .listener = &g_tls_listen_addr[s->slot[q->slot].listener] };
  s->asks = q;
  s->taken_way = -1;
  const msg_out_t out = msg_serve(&s->env, &s->cl[q->slot].peer, st, msg, (uint16_t)len, again, &alen, &task, MSG_TLS);
  if (out == MSG_PARKED) {
    if (again) return;
    if (w) {
      place_keep(s, w, q, msg, len);
      return;
    }
    (void)park_cancel_msg(&s->park, st->park_idx, st->park_gen);      /* (its zone has been asked for all the same) */
    park_cnt_note(PARK_CNT_ZONE_ROOM);
  }
  if (again) place_free(s, w);
  if (s->taken_way >= 0 && out != MSG_XFER) xfer_not(s);
  switch (out) {
    case MSG_XFER:
      if (xfer_say(s, q)) return;
      break;
    case MSG_ANSWER:
    case MSG_ANSWER_CLOSE:                 /* (RFC 7858 3.4: the connection stays) */
      if (tls_back_end(&s->b, q, s->env.res_buf, (size_t)alen)) return;
      break;                               /* (cannot be: there was room when the query was taken, and room does not shrink by itself (tls_ring_t.seen)) */
    case MSG_DROPPED:
    case MSG_PARKED:
      if (tls_back_end(&s->b, q, NULL, 0)) return;
      break;
    case MSG_TAKEN:
      if (!task.update_at) {
        give_away(s, q, &task);
      } else if (alen <= UPDATE_NO) {
        update_wait(s, q, &task, s->env.res_buf, (size_t)alen, dns_mono_ms());
      } else {                             /* (cannot be) */
        free(task.req_buf);
        (void)tls_back_end(&s->b, q, s->env.res_buf, (size_t)alen);
      }
      return;
    default: break;
  }
  tls_back_close(&s->b, q->slot, q->gen);  /* malformed, or no memory */
  client_gone(s, q->slot);
}

/* The zones that came, and the times that are up (park_service() is the same for the workers) */
static void parked(srv_t *s) {
  if (!s->park_on) return;
  (void)park_collect(&s->park, s->ctx->thread_id, s->env.park_timeout_ms);
  park_entry_t *e;
  while (tls_back_room(&s->b) && (e = park_next_done(&s->park)) != NULL) {
    if (e->attach) store_status_note_cold(e->state == PARK_TIMEOUT ? 0 : (uint64_t)(dns_mono_ns() - e->t_park_ns), e->state == PARK_TIMEOUT ? STORE_COLD_TIMEOUT : STORE_COLD_ATTACH);
    place_t *const w = e->ctx_idx < WAITS_SMALL + WAITS_LARGE ? &s->place[e->ctx_idx] : NULL;
    const bool ours = w && w->used && w->st.parked && w->st.slot_gen == e->ctx_gen;
    msg_state_t how;
    park_msg_done(e, &how);
    park_release(&s->park, e);
    if (!ours) continue;
    msg_state_woken(&w->st, &how);
    const tls_query_t q = w->q;            /* (the place may be free, and somebody else's, when query() comes back) */
    query(s, &q, w, w->msg, w->len);
  }
}

static void late_answers(srv_t *s) {
  late_take(s);
  while (s->late && tls_back_end(&s->b, &s->late->q, s->late->msg, s->late->len)) {
    tls_late_t *const l = s->late;
    s->late = l->next;
    late_free(l);
  }
}

/* What came over the link.  true: there may be more */
static bool link_frames(srv_t *s) {
  tls_back_got_t e;
  tls_back_event_t r = TLS_B_NONE;
  int n = 0;
  for (; n < QUERIES; n++) {
    r = tls_back_next(&s->b, &e, s->buf);
    if (r <= TLS_B_FULL) break;
    if (r == TLS_B_CLOSED) {
      tls_xfers_closed(&s->x, e.q.slot, e.q.gen);
      client_gone(s, e.q.slot);
    }
    if (r != TLS_B_QUERY) continue;
    /* (its answer is written before anything that has waited for room: the room that was looked at is for this one) */
    query(s, &e.q, s->park_on ? place_look(s, e.len, e.q.slot) : NULL, s->buf, e.len);
    if (n % BELL_EVERY == BELL_EVERY - 1) ring_bell(s, TLS_WANT_DATA);
  }
  if (n > 0) ring_bell(s, TLS_WANT_ROOM);
  return n == QUERIES;
}

/* ---- new connections ---- */

/* Anybody can cause these lines: once a minute at most */
static bool minute(int64_t *said_ms, int64_t now) {
  if (*said_ms != 0 && now - *said_ms < SAID_MS) return false;
  *said_ms = now;
  return true;
}

static void listeners(srv_t *s, bool on) {
  struct kevent ev[KARIDNS_TLS_LISTEN_MAX];
  int n = 0;
  for (int i = 0; i < KARIDNS_TLS_LISTEN_MAX; i++) {
    if (g_tls_listen_fd[i] < 0) continue;
    EV_SET(&ev[n], g_tls_listen_fd[i], EVFILT_READ, on ? EV_ADD | EV_ENABLE : EV_DISABLE, 0, 0, LISTENER_UDATA);
    n++;
  }
  if (kevent(s->kq, ev, n, NULL, 0, NULL) != 0) syslog(LOG_ERR, "[TLS] the listeners cannot be %s: %m", on ? "watched" : "paused");
  s->resting = !on;
}

/* false: closed at once */
static bool take_client(srv_t *s, int l, int fd, const struct sockaddr_storage *peer, socklen_t len, int64_t now) {
  if (s->blackhole_on && blackholed(s, peer)) return false;
  tls_open_msg_t m;
  const int slot = tls_back_open(&s->b, (uint32_t)l, &m);
  if (slot < 0) {                          /* tls-clients are open, or karidns-tls does not run */
    if (s->srv.link && s->b.in_use == s->nslot && minute(&s->many_said_ms, now))      /* (BIND logs that its tcp-clients are reached) */
      syslog(LOG_WARNING, "[TLS] %u clients are connected, as many as tls-clients allows: new ones are closed at once (said once a minute at most)", s->nslot);
    return false;
  }
  client_t *const c = &s->cl[slot];
  msg_peer_t *const p = &c->peer;
  memset(p, 0, sizeof(*p));
  memcpy(&p->client_addr, peer, sizeof(*peer));
  p->client_len = len;
  (void)client_ip_text(peer, p->client_ip);
  p->server_len = sizeof(p->server_addr);
  p->has_server_addr = getsockname(fd, (struct sockaddr *)&p->server_addr, &p->server_len) == 0;
  if (tls_pass_socket(s->srv.link->fd[TLS_LINK_CHAN], &m, sizeof(m), fd)) return true;
  tls_back_unopen(&s->b, (uint32_t)slot);
  return false;
}

static void accept_some(srv_t *s, int64_t now) {
  if (now - s->window_ms >= INTAKE_MS) {
    s->window_ms = now;
    s->taken = s->refused = 0;
    if (s->resting) listeners(s, true);
  }
  if (!s->knock) return;                   /* (one that has more than this turn takes says so again: the events of the listeners are not cleared) */
  s->knock = false;
  int left = ACCEPTS;
  bool turn_given = false;
  for (int k = 0, l = s->next_listener; k < KARIDNS_TLS_LISTEN_MAX && left > 0 && !s->resting; k++, l = (l + 1) % KARIDNS_TLS_LISTEN_MAX) {
    if (g_tls_listen_fd[l] < 0) continue;
    if (!turn_given) s->next_listener = (l + 1) % KARIDNS_TLS_LISTEN_MAX;      /* (another one is first in each turn: a crowd at one listener does not shut out the clients of the others) */
    turn_given = true;
    while (left > 0 && !s->resting) {
      struct sockaddr_storage peer;
      socklen_t len;
      const int fd = tls_accept(g_tls_listen_fd[l], &peer, &len);
      if (fd < 0) {
        if (errno == ECONNABORTED || errno == EINTR) continue;
        if (errno != EMFILE && errno != ENFILE && errno != ENOBUFS && errno != ENOMEM) break;
        if (minute(&s->full_said_ms, now)) syslog(LOG_WARNING, "[TLS] clients cannot be accepted: %m; they wait until something is closed (said once a minute at most)");
        listeners(s, false);               /* (until the next window: what is open frees descriptors) */
        break;
      }
      left--;
      atomic_fetch_add_explicit(&g_tls_srv.shm->accepted, 1, memory_order_relaxed);
      const bool taken = take_client(s, l, fd, &peer, len, now);
      close(fd);                           /* (karidns-tls has its own; nobody can make this wait: dns_tls_sup.c, the rights of the listeners) */
      if (taken) {
        s->taken++;
      } else {
        s->refused++;
        atomic_fetch_add_explicit(&g_tls_srv.shm->refused, 1, memory_order_relaxed);
      }
      if (s->taken >= INTAKE_TAKEN || s->refused >= INTAKE_REFUSED) listeners(s, false);
    }
  }
}

/* ---- the thread ---- */

static void sooner(int64_t *t, int64_t v) {
  if (v < 0) v = 0;
  if (*t < 0 || v < *t) *t = v;
}

static void read_config(srv_t *s) {
  rcu_reader_enter(s->ctx);
  server_config_t *const c = acquire_config_snapshot();
  s->env.qlog_enabled = c && c->logging.queries_enabled;
  s->env.eff_max_qps = s->env.qlog_enabled ? get_effective_query_log_max_qps(c) : 0;
  s->blackhole_on = s->env.blackhole_on = c && c->blackhole;
  release_config_snapshot(c);
  rcu_reader_exit(s->ctx);
}

/* One turn.  How long the thread may sleep: -1 no limit, 0 there is more to do */
static int64_t turn(srv_t *s, bool new_links) {
  int64_t now = dns_mono_ms(), ms = -1;
  if (new_links && s->srv.e) link_messages(s, &s->srv, now);
  if (new_links && s->cli.e) link_messages(s, &s->cli, now);
  peers_tick(s, now);
  read_config(s);
  (void)tls_back_tick(&s->b, now);
  if (s->x_tick != s->b.tick) {            /* does karidns-tls give back what it owes? */
    s->x_tick = s->b.tick;
    const tls_broken_t bad = tls_xfers_tick(&s->x, s->x_tick);
    if (bad != TLS_OK) tls_back_break(&s->b, bad);
  }
  if (s->b.wake) ring_bell(s, TLS_WANT_DATA | TLS_WANT_ROOM);
  const bool more = link_frames(s);
  parked(s);
  late_answers(s);
  if (s->nupdate > 0) updates(s, dns_mono_ms());
  ring_bell(s, TLS_WANT_DATA);
  if (s->b.broken) link_broken(s, &s->srv, s->b.broken, now);
  accept_some(s, now);
  if (s->active != s->b.in_use) {
    s->active = s->b.in_use;
    atomic_store_explicit(&g_tls_srv.shm->active, s->active, memory_order_relaxed);
  }
  if (more) return 0;
  now = dns_mono_ms();
  bad_again(&s->srv, now);
  bad_again(&s->cli, now);
  if (s->srv.bad) sooner(&ms, s->srv.bad_ms + BAD_MS - now);
  if (s->cli.bad) sooner(&ms, s->cli.bad_ms + BAD_MS - now);
  if (s->cli.link) sooner(&ms, s->cli_ms + TLS_TICK_MS - now);
  if (s->update && s->update->since_ms + UPDATE_WAIT_MS > now) sooner(&ms, s->update->since_ms + UPDATE_WAIT_MS - now);      /* (one whose time is up waits for room in the ring: the bell says so) */
  if (s->resting) sooner(&ms, s->window_ms + INTAKE_MS - now);
  if (s->park.nwait > 0) sooner(&ms, s->park.nunsent ? 1 : park_next_deadline_ms(&s->park, now));      /* (nunsent: a request that a full ring refused is made again) */
  return ms;
}

static bool srv_init(srv_t *s, worker_ctx_t *ctx) {
  s->ctx = ctx;
  s->kq = kqueue();
  if (g_tls_srv.wanted) s->srv.e = &g_tls_srv;
  if (g_tls_cli.wanted) s->cli.e = &g_tls_cli;
  if (s->kq < 0 || (!s->srv.e && !s->cli.e) || (s->srv.e && (g_tls_srv.ctl_fd < 0 || g_tls_srv.req_fd < 0)) || (s->cli.e && (g_tls_cli.ctl_fd < 0 || g_tls_cli.req_fd < 0)) || !ways_init(s)) return false;
  tls_shm_t *const shm = s->srv.e ? g_tls_srv.shm : g_tls_cli.shm;
  s->late_wakes = &shm->late_wakes;
  tls_sleeper_init(&s->sleeper, s->kq, -1, &s->no_wait, s->late_wakes);

  struct kevent ev[5];
  int n = 0;
  if (s->srv.e) EV_SET(&ev[n++], g_tls_srv.ctl_fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
  if (s->cli.e) EV_SET(&ev[n++], g_tls_cli.ctl_fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
  EV_SET(&ev[n++], TLS_LATE_IDENT, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
  EV_SET(&ev[n++], PARK_WAKE_IDENT, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
  EV_SET(&ev[n++], getppid(), EVFILT_PROC, EV_ADD | EV_CLEAR, NOTE_EXIT, 0, PARENT_UDATA);
  if (kevent(s->kq, ev, n, NULL, 0, NULL) != 0) return false;
  atomic_store_explicit(&g_late_kq, s->kq, memory_order_release);
  tls_back_init(&s->b, NULL, 0, shm);
  if (!s->srv.e) return true;              /* (nothing below: no client, no query) */

  s->nslot = g_tls_max_clients;
  s->slot = calloc(s->nslot, sizeof(tls_slot_t));
  s->cl = calloc(s->nslot, sizeof(client_t));
  s->env = (msg_env_t){ .ctx = ctx, .park_timeout_ms = PARK_DEFAULT_TIMEOUT_MS, .res_buf = malloc(TLS_FRAME_MAX), .cc = calloc(1, sizeof(compress_ctx_t)), .kq = -1 };
  if (!s->slot || !s->cl || !s->env.res_buf || !s->env.cc || !updates_init(s)) return false;
  s->env.updates_refused = &g_tls_srv.shm->updates_refused;
  s->env.xfr_channel = xfer_channel;
  s->env.xfr_arg = s;
  tls_back_init(&s->b, s->slot, s->nslot, g_tls_srv.shm);

  rcu_reader_enter(ctx);
  server_config_t *const c = acquire_config_snapshot();
  const bool db = c && c->database.enabled;      /* only a database zone can be out of memory (worker_thread_func()) */
  if (db) s->env.park_timeout_ms = park_timeout_effective(c->database.park_timeout_ms);
  release_config_snapshot(c);
  rcu_reader_exit(ctx);
  if (db) {
    if (!places_init(s) || !park_init(&s->park, WAITS_SMALL + WAITS_LARGE)) return false;
    park_register_worker(ctx->thread_id, s->kq);
    park_set_worker(&s->park, ctx->thread_id);
    s->park_on = true;
    s->env.park = &s->park;
  }
  return true;
}

void *tls_thread_func(void *arg) {
  worker_ctx_t *const ctx = arg;
  srv_t *const s = calloc(1, sizeof(*s));
  struct kevent ev[EVENTS];
  dns_thread_name("kd-tls");
  logev_set_thread_sink(qlog_event_sink, ctx);
  store_reader_nosleep(true);              /* (as a worker: the zone store never makes this thread sleep) */
  (void)store_reader_nofault_init();
  update_not_here();
  const bool ok = s && srv_init(s, ctx);
  if (!ok && !tls_off_all("its thread cannot start (no memory or no descriptor left?)")) {
    syslog(LOG_ERR, "[TLS] the thread for DNS over TLS cannot start: %m");
    atomic_fetch_add(&g_worker_start_failures, 1);
  }
  atomic_fetch_add(&g_bound_workers, 1);
  if (!ok) return NULL;                    /* (the server does not start: nothing is freed) */
  SPIN_WAIT_WHILE(!atomic_load_explicit(&g_privilege_drop_complete, memory_order_acquire));
  while (db_ingest_hold_queries()) usleep(1000);
  listeners(s, true);

  int fails = 0;
  bool new_links = true;
  while (fails < KQ_TRIES) {
    const int64_t ms = turn(s, new_links);
    const int n = tls_sleep(&s->sleeper, tls_back_wants(&s->b), tls_back_work, &s->b, ms, s->b.in_use > 0, ev, EVENTS);
    new_links = false;
    if (n < 0) {
      fails++;
      usleep(1000);
      continue;
    }
    fails = 0;
    for (int i = 0; i < n; i++) {
      if (ev[i].udata == PARENT_UDATA) backend_shutdown(0);
      if (ev[i].udata == LISTENER_UDATA) s->knock = true;
      if (ev[i].filter == EVFILT_READ && ((s->srv.e && ev[i].ident == (uintptr_t)g_tls_srv.ctl_fd) || (s->cli.e && ev[i].ident == (uintptr_t)g_tls_cli.ctl_fd))) new_links = true;
    }
  }
  syslog(LOG_CRIT, "[Backend] (proc.thread-lost) the thread for DNS over TLS gave up after %d failures of its kqueue in a row (%m): no DNS over TLS until the server is started again; UDP and TCP go on", fails);
  if (s->srv.link) link_leave(s, &s->srv);
  if (s->cli.link) link_leave(s, &s->cli);
  for (int i = 0; i < KARIDNS_TLS_LISTEN_MAX; i++) {      /* (clients get a refusal and go elsewhere) */
    if (g_tls_listen_fd[i] >= 0) close(g_tls_listen_fd[i]);
    g_tls_listen_fd[i] = -1;
  }
  return NULL;
}
