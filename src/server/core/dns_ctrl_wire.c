/* dns_ctrl_wire.c - see dns_ctrl_wire.h */
#include "dns_ctrl_wire.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <syslog.h>
#include <unistd.h>
#include "dns_ctrl_link.h"
#include "dns_utils.h"
#include "tls_msg.h"

/* what the answer of an operation that is waited for can take of the output, reserved when it starts */
#define PARK_TLVS (CTL_POOL_SMALL - CTL_ENV_LEN)
#define PARK_ROOM (CTL_KCW_RESP_HDR + PARK_TLVS)

_Static_assert(CTRL_WIRE_IN >= CTL_KCW_REQ_MAX && CTRL_WIRE_OUT >= CTRL_WIRE_PARK * PARK_ROOM + CTL_KCW_CEILING_LEN + CTL_KCW_RESP_MAX, "the longest request, and the longest answer beside all that is reserved");

static void watch(ctrl_wire_t *w, int fd, short filter, unsigned short flags) {
  struct kevent ev;
  if (w->kq < 0 || fd < 0) return;
  EV_SET(&ev, fd, filter, flags, 0, 0, NULL);
  if (kevent(w->kq, &ev, 1, NULL, 0, NULL) != 0 && flags == EV_ADD) syslog(LOG_ERR, "[CTRL] kevent: %m");
}

static void reading(ctrl_wire_t *w, bool on) {
  if (w->reading != on) watch(w, w->in, EVFILT_READ, on ? EV_ADD : EV_DELETE);
  w->reading = on;
}

static void writing(ctrl_wire_t *w, bool on) {
  if (w->writing != on) watch(w, w->out, EVFILT_WRITE, on ? EV_ADD : EV_DELETE);
  w->writing = on;
}

void ctrl_wire_init(ctrl_wire_t *w, int hand, uint32_t ceiling, ctrl_wire_exec_fn exec, void *arg) {
  memset(w, 0, sizeof(*w));
  w->kq = w->in = w->out = -1;
  w->hand = hand;
  w->ceiling = ceiling & CTL_R_ALL;
  w->exec = exec;
  w->arg = arg;
}

void ctrl_wire_kqueue(ctrl_wire_t *w, int kq) {
  const bool wr = w->writing, rd = w->reading;
  w->kq = kq;
  watch(w, w->hand, EVFILT_READ, EV_ADD);
  w->writing = w->reading = false;
  reading(w, rd);
  writing(w, wr);
}

void ctrl_wire_close(ctrl_wire_t *w) {
  if (w->in >= 0) close(w->in);            /* (their filters go with them) */
  if (w->out >= 0) close(w->out);
  w->in = w->out = -1;
  w->reading = w->writing = w->again = w->greeted = w->ceiling_due = false;
  w->ilen = w->oat = w->olen = 0;
}

static void broken(ctrl_wire_t *w, const char *why) {
  w->broken++;
  syslog(LOG_ERR, "[CTRL] (ctrl.link.broken) karidns-ctrl %s: its connection to the server ends, and it is started again.  DNS and karictl are not affected", why);
  ctrl_wire_close(w);
}

/* ---- the output ---- */

static size_t pending(const ctrl_wire_t *w) { return w->olen - w->oat; }

static size_t parked_room(const ctrl_wire_t *w) {
  size_t n = 0;
  for (int i = 0; i < CTRL_WIRE_PARK; i++) n += w->parked[i].id && w->parked[i].link == w->link ? PARK_ROOM : 0;
  return n;
}

/* Where the next n octets go; the caller knows that there is room */
static uint8_t *tail(ctrl_wire_t *w, size_t n) {
  if (w->olen + n > CTRL_WIRE_OUT) {
    memmove(w->ob, w->ob + w->oat, pending(w));
    w->olen = pending(w);
    w->oat = 0;
  }
  return w->ob + w->olen;
}

static void queued(ctrl_wire_t *w, size_t n) {
  if (pending(w) == 0) w->moved_ms = dns_mono_ms();
  w->olen += n;
}

static void ceiling_say(ctrl_wire_t *w) {
  if (!w->ceiling_due || w->out < 0 || CTRL_WIRE_OUT - pending(w) - parked_room(w) < CTL_KCW_CEILING_LEN) return;      /* (no room: when some of it has been taken) */
  w->ceiling_due = false;
  queued(w, ctl_kcw_put_ceiling(tail(w, CTL_KCW_CEILING_LEN), w->ceiling));
}

static void output(ctrl_wire_t *w) {
  if (w->out < 0) return;
  ceiling_say(w);
  while (pending(w)) {
    const ssize_t n = write(w->out, w->ob + w->oat, pending(w));
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && errno != EAGAIN) {        /* (EPIPE: karidns-ctrl has ended, and the manager says so) */
      ctrl_wire_close(w);
      return;
    }
    if (n < 0) break;
    w->oat += (size_t)n;
    w->moved_ms = dns_mono_ms();
    w->again = true;                       /* (a request may have waited for this room) */
  }
  if (!pending(w)) w->oat = w->olen = 0;
  writing(w, pending(w) > 0);
}

/* ---- answers ---- */

/* A state-changing request is said with its peer and its outcome (docs/kdctl1-spec.md 12.6) */
static void said(const ctl_op_t *op, const char *peer, const char *what, uint16_t status) {
  if (op->flags & CTL_OPF_CHANGES) syslog(LOG_NOTICE, "[Control] peer '%s' (remote): %s%s: %s", peer, op->name, what, ctl_status_name(status));
}

/* " zone view" of a request as text: a peer has written it */
static void what_text(const uint8_t *tlv, size_t len, char *out, size_t cap) {
  static const uint16_t TAG[] = { CTL_T_ZONE, CTL_T_VIEW };
  size_t n = 0;
  ctl_tlv_t t;
  for (int i = 0; i < 2; i++) {
    if (!ctl_tlv_find(tlv, len, TAG[i], &t)) continue;
    if (n < cap - 1) out[n++] = ' ';
    for (size_t k = 0; k < t.len && n < cap - 1; k++) out[n++] = t.val[k] > 0x20 && t.val[k] < 0x7f ? (char)t.val[k] : '?';
  }
  out[n] = '\0';
}

static ctrl_wire_parked_t *place(ctrl_wire_t *w, uint32_t id) {
  for (int i = 0; i < CTRL_WIRE_PARK; i++) if (w->parked[i].id == id) return &w->parked[i];
  return NULL;
}

static void respond(ctrl_wire_t *w, uint16_t op, uint16_t status, const uint8_t token[CTL_REQID_LEN], const uint8_t *tlv, size_t len) {
  uint8_t *const p = tail(w, CTL_KCW_RESP_HDR + len);
  if (len) memmove(p + CTL_KCW_RESP_HDR, tlv, len);      /* (they may be in the output already, further on) */
  ctl_kcw_put_response(p, op, status, token, len);
  queued(w, CTL_KCW_RESP_HDR + len);
}

void ctrl_wire_finish(ctrl_wire_t *w, uint32_t later, uint16_t status, const uint8_t *tlv, size_t len) {
  ctrl_wire_parked_t *const p = later ? place(w, later) : NULL;
  if (!p) return;
  said(p->op, p->peer, p->what, status);
  if (len > PARK_TLVS) status = CTL_ST_TOO_LARGE, len = 0;
  const bool here = p->link == w->link && w->out >= 0;
  p->id = 0;                               /* (its room is free now, and taken by this) */
  if (!here) return;
  respond(w, p->op->op, status, p->token, tlv, len);
  output(w);
}

/* ---- requests ---- */

/* The answers of operations that waited can come while this one runs, and go before it: they have their room in front of the place where its TLVs are written */
static void run(ctrl_wire_t *w, const ctl_op_t *op, const ctl_kcw_t *f) {
  ctrl_wire_parked_t *const p = place(w, 0);
  const size_t gap = parked_room(w) + CTL_KCW_CEILING_LEN + CTL_KCW_RESP_HDR;
  char what[sizeof(p->what)];
  uint8_t token[CTL_REQID_LEN];
  const uint32_t link = w->link;
  what_text(f->tlv, f->env.body_len, what, sizeof(what));
  memcpy(token, f->env.request_id, sizeof(token));
  ctrl_wire_req_t q = { .op = op->op, .peer = f->peer, .tlv = f->tlv, .len = f->env.body_len };
  ctrl_wire_answer_t a = { .cap = op->resp_max - CTL_ENV_LEN };
  a.tlv = tail(w, gap + a.cap) + gap;
  if (p) {
    if (++w->next_id == 0) w->next_id = 1;
    *p = (ctrl_wire_parked_t){ .id = w->next_id, .link = 0, .op = op };      /* (no room of its own while it runs) */
    memcpy(p->token, token, sizeof(token));
    snprintf(p->peer, sizeof(p->peer), "%s", f->peer);
    snprintf(p->what, sizeof(p->what), "%s", what);
    q.later = p->id;
  }
  w->requests++;
  const uint16_t status = w->exec(w->arg, &q, &a);
  if (status == CTRL_WIRE_LATER) {
    if (p) p->link = link;
    return;
  }
  if (p) p->id = 0;
  said(op, f->peer, what, status);
  if (w->out < 0 || w->link != link) return;
  ceiling_say(w);
  respond(w, op->op, status, token, a.tlv, a.len);
}

/* One request, or none: *took says how many octets of the input it was.  false: it has to wait for room in the output */
static bool request(ctrl_wire_t *w, const ctl_kcw_t *f) {
  const ctl_op_t *const op = ctl_op_find(f->env.op);
  const bool known = op && (op->flags & CTL_OPF_BACKEND);
  const size_t need = parked_room(w) + PARK_ROOM + CTL_KCW_CEILING_LEN + CTL_KCW_RESP_HDR + (known ? op->resp_max : 0);
  if (CTRL_WIRE_OUT - pending(w) < need) return false;
  if (!known) {
    respond(w, f->env.op, CTL_ST_UNKNOWN_OP, f->env.request_id, NULL, 0);
  } else if (op->right & ~(f->rights & w->ceiling)) {
    char what[320];
    w->denied++;
    what_text(f->tlv, f->env.body_len, what, sizeof(what));
    said(op, f->peer, what, CTL_ST_DENIED);
    respond(w, f->env.op, CTL_ST_DENIED, f->env.request_id, NULL, 0);
  } else {
    run(w, op, f);
  }
  return true;
}

void ctrl_wire_turn(ctrl_wire_t *w) {
  size_t used = 0;
  bool one = false;
  output(w);                               /* (first: this thread may have been in a reload for longer than that, and karidns-ctrl has read meanwhile) */
  if (w->in < 0) return;
  if (pending(w) && dns_mono_ms() - w->moved_ms >= CTRL_WIRE_STALL_MS) return broken(w, "has taken no answer for 30 s");
  w->again = false;
  while (!one) {
    ctl_kcw_t f;
    const int n = ctl_kcw_next(w->ib + used, w->ilen - used, CTL_KCW_DAEMON, !w->greeted, &f);
    if (n < 0) return broken(w, "has sent what is no request");
    if (n == 0) break;
    if (f.type == CTL_KCW_HELLO) {
      if (f.version != CTL_KCW_VERSION) return broken(w, "speaks another version of KCW1");
      w->greeted = true;
    } else {
      if (!request(w, &f)) break;
      if (w->in < 0) return;               /* (the operation has closed it) */
      one = w->again = true;
    }
    used += (size_t)n;
  }
  if (used) memmove(w->ib, w->ib + used, w->ilen - used);
  w->ilen -= used;
  reading(w, w->ilen < CTRL_WIRE_IN);
  output(w);
}

static void input(ctrl_wire_t *w) {
  if (w->ilen == CTRL_WIRE_IN) return;
  const ssize_t n = read(w->in, w->ib + w->ilen, CTRL_WIRE_IN - w->ilen);
  if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
  if (n <= 0) {                            /* karidns-ctrl has ended; the manager starts another one, and sends its pipes */
    ctrl_wire_close(w);
    return;
  }
  w->ilen += (size_t)n;
  w->again = true;
}

/* ---- the pipes from the manager ---- */

/* They are what the manager meant to send, in this order: with these rights and no others.  (They are limited here all the same: this costs nothing, and does not depend on the comparison) */
static bool fds_ok(const int fd[CTRL_LINK_FDS]) {
  cap_rights_t want[CTRL_LINK_FDS], have;
  cap_rights_init(&want[CTRL_LINK_IN], CAP_READ, CAP_EVENT);
  cap_rights_init(&want[CTRL_LINK_OUT], CAP_WRITE, CAP_EVENT);
  want[CTRL_LINK_FEED_IN] = want[CTRL_LINK_SUB_IN] = want[CTRL_LINK_IN];
  want[CTRL_LINK_FEED_OUT] = want[CTRL_LINK_SUB_OUT] = want[CTRL_LINK_OUT];
  for (int i = 0; i < CTRL_LINK_FDS; i++) {
    if (cap_rights_get(fd[i], &have) != 0) {
      if (errno == ENOSYS) continue;       /* (a kernel without Capsicum) */
      return false;
    }
    if (!cap_rights_contains(&have, &want[i]) || !cap_rights_contains(&want[i], &have) || cap_rights_limit(fd[i], &want[i]) != 0) return false;
  }
  return true;
}

static void pipes_give(void (*to)(int, int), int in, int out) {
  if (to) {
    to(in, out);
    return;
  }
  close(in);
  close(out);
}

static void lost(const char *why) {
  syslog(LOG_ERR, "[CTRL] (ctrl.link.lost) the connection to a karidns-ctrl that was started cannot be used: %s.  It is started again", why);
}

/* false: no message is there */
static bool take_over(ctrl_wire_t *w) {
  ctrl_link_msg_t m;
  int fd[CTRL_LINK_FDS];
  const int n = tls_recv_fds(w->hand, &m, sizeof(m), fd, CTRL_LINK_FDS);      /* (at most this many, closed on exec; a message that was cut is closed and refused) */
  if (n == -1 && errno == EAGAIN) return false;
  if (n < 0) {
    lost(n == -2 ? "the message of the manager is damaged" : strerror(errno));
    return n == -2;
  }
  if (!w->ib) w->ib = malloc(CTRL_WIRE_IN);
  if (!w->ob) w->ob = malloc(CTRL_WIRE_OUT);
  const bool whole = m.magic == CTRL_LINK_MAGIC && n == CTRL_LINK_FDS, again = whole && (int32_t)(m.start - w->start) <= 0;
  if (!whole || again || !fds_ok(fd) || !w->ib || !w->ob) {
    for (int i = 0; i < n; i++) close(fd[i]);      /* (karidns-ctrl sees the end of its pipes, and ends) */
    lost(!whole ? "the message of the manager is not known" : again ? "the message of the manager came twice" : !w->ib || !w->ob ? "no memory" : "the pipes do not have the rights they need");
    return true;
  }
  ctrl_wire_close(w);
  w->start = m.start;
  w->in = fd[CTRL_LINK_IN];
  w->out = fd[CTRL_LINK_OUT];
  pipes_give(w->feed, fd[CTRL_LINK_FEED_IN], fd[CTRL_LINK_FEED_OUT]);
  pipes_give(w->sub, fd[CTRL_LINK_SUB_IN], fd[CTRL_LINK_SUB_OUT]);
  if (++w->link == 0) w->link = 1;
  reading(w, true);
  queued(w, ctl_kcw_put_hello(tail(w, CTL_KCW_HELLO_LEN), w->ceiling));
  output(w);
  return true;
}

bool ctrl_wire_event(ctrl_wire_t *w, const struct kevent *ev) {
  if (ev->filter == EVFILT_READ && w->hand >= 0 && ev->ident == (uintptr_t)w->hand) {
    while (take_over(w)) { }
  } else if (ev->filter == EVFILT_READ && w->in >= 0 && ev->ident == (uintptr_t)w->in) {
    input(w);
  } else if (ev->filter == EVFILT_WRITE && w->out >= 0 && ev->ident == (uintptr_t)w->out) {
    output(w);
  } else {
    return false;
  }
  return true;
}

int ctrl_wire_wait_ms(const ctrl_wire_t *w) {
  if (w->in < 0) return -1;
  if (w->again) return 0;
  if (!pending(w)) return -1;
  const int64_t left = w->moved_ms + CTRL_WIRE_STALL_MS - dns_mono_ms();
  return left > 0 ? (int)left : 0;
}

void ctrl_wire_ceiling(ctrl_wire_t *w, uint32_t ceiling) {
  ceiling &= CTL_R_ALL;
  if (ceiling == w->ceiling) return;
  w->ceiling = ceiling;
  w->ceiling_due = w->out >= 0;
}
