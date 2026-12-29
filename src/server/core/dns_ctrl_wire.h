#ifndef DNS_CTRL_WIRE_H
#define DNS_CTRL_WIRE_H

/*
 * dns_ctrl_wire.h - the Backend's end of the connection to karidns-ctrl (0.8 B1; KCW1, docs/kdctl1-spec.md 14.7).
 *
 * karidns-ctrl is the process that strangers reach first, so everything it sends is taken as hostile, and nothing it does or leaves undone holds the control thread up: the two pipes
 * do not block, the memory is of fixed size, and one operation at most runs in one turn of the thread, after the clients of karictl.  A request is not started before there is room for
 * its answer.  What an operation does is not known here: it is a callback (ctrl_wire_exec_fn).
 *
 * Every descriptor comes from the manager (dns_ctrl_sup.c) over a socket pair that was made before the forks: four pipe ends for every start of karidns-ctrl, whose rights are looked
 * at and limited as soon as they are there.  Two of them are for this file; the others go to the threads of the feeds at once (feed, sub).  All of it runs on the control thread.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "ctl_kcw.h"

struct kevent;

#define CTRL_WIRE_IN 65536                 /* requests that wait */
#define CTRL_WIRE_OUT 1048576              /* answers that karidns-ctrl has not taken yet */
#define CTRL_WIRE_PARK 24                  /* operations that are answered later.  Fewer than CTRL_PARK_MAX: karictl always gets a place */
#define CTRL_WIRE_STALL_MS 30000           /* no octet of the waiting answers was taken: the connection ends */

typedef struct {
  uint16_t op;                             /* one of the Backend (CTL_OPF_BACKEND), which the rights of the peer and the ceiling allow */
  const char *peer;
  const uint8_t *tlv;                      /* have passed ctl_tlv_check(); until the callback returns */
  size_t len;
  uint32_t later;                          /* for ctrl_wire_finish(); 0: no place is free, the operation has to be answered now (CTL_ST_BUSY) */
} ctrl_wire_req_t;
typedef struct {                           /* where the TLVs of the answer go: ctl_tlv_put(a->tlv, a->cap, &a->len, ...) */
  uint8_t *tlv;
  size_t cap, len;
} ctrl_wire_answer_t;
/* Runs an operation; the status of the answer (CTL_ST_*), or CTRL_WIRE_LATER: ctrl_wire_finish() is called once, after this has returned */
#define CTRL_WIRE_LATER 0xffffu
typedef uint16_t (*ctrl_wire_exec_fn)(void *arg, const ctrl_wire_req_t *q, ctrl_wire_answer_t *a);

typedef struct {
  uint32_t id;                             /* 0: free */
  uint32_t link;                           /* the connection it came over: the answer to one that is gone is only logged */
  const ctl_op_t *op;
  uint8_t token[CTL_REQID_LEN];
  char peer[CTL_NAME_LEN], what[320];      /* for the log: the zone and the view */
} ctrl_wire_parked_t;

typedef struct {
  ctrl_wire_exec_fn exec;
  void *arg;
  void (*feed)(int in, int out);           /* takes the pipes of the zones; NULL: they are closed */
  void (*sub)(int in, int out);            /* ... of the zones that come from other servers */
  int kq, hand;                            /* hand: from the manager, ctrl_link_msg_t; -1: no remote-control */
  int in, out;                             /* the pipes; -1: no connection */
  uint32_t link;                           /* its number here: 1, 2, 3 ... */
  uint32_t start;                          /* the last start of karidns-ctrl whose pipes came */
  uint32_t ceiling;                        /* permissions-ceiling of this configuration (CTL_R_*) */
  bool greeted;                            /* the HELLO of karidns-ctrl has come */
  bool reading, writing;                   /* the filters are there */
  bool again;                              /* a request may be waiting that can run now */
  bool ceiling_due;
  uint8_t *ib, *ob;
  size_t ilen, oat, olen;
  int64_t moved_ms;                        /* when karidns-ctrl last took something, or the first octet began to wait */
  uint32_t next_id;
  ctrl_wire_parked_t parked[CTRL_WIRE_PARK];
  uint64_t requests, denied, broken;
} ctrl_wire_t;

void ctrl_wire_init(ctrl_wire_t *w, int hand, uint32_t ceiling, ctrl_wire_exec_fn exec, void *arg);
/* The filters in this kqueue: at the start, and when the control thread has made a new one */
void ctrl_wire_kqueue(ctrl_wire_t *w, int kq);
/* true: the event was for this file, and has been handled */
bool ctrl_wire_event(ctrl_wire_t *w, const struct kevent *ev);
/* Once in every turn of the thread, after everything local: one request at most */
void ctrl_wire_turn(ctrl_wire_t *w);
/* How long the thread may sleep; -1: until something happens */
int ctrl_wire_wait_ms(const ctrl_wire_t *w);
/* The answer to an operation that said CTRL_WIRE_LATER */
void ctrl_wire_finish(ctrl_wire_t *w, uint32_t later, uint16_t status, const uint8_t *tlv, size_t len);
/* A new permissions-ceiling is in force: at once here, and karidns-ctrl hears of it before the answer to the request that brought it */
void ctrl_wire_ceiling(ctrl_wire_t *w, uint32_t ceiling);
/* The connection ends; karidns-ctrl learns it from the ends of the pipes.  Operations that run go on */
void ctrl_wire_close(ctrl_wire_t *w);

#endif /* DNS_CTRL_WIRE_H */
