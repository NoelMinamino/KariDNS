#ifndef CTRL_KCW_H
#define CTRL_KCW_H

/*
 * ctrl_kcw.h - karidns-ctrl's end of the connection to the Backend (docs/kdctl1-spec.md 14.7): requests go out with a token that names their call, and an
 * answer is taken only by the call that is waiting for it.  No kqueue here, and nothing is logged: ctrl_serve.c does both.
 */

#include "ctl_kcw.h"

#define CTRL_KCW_OUT (CTL_KCW_HELLO_LEN + CTL_BACKEND_PLACES * CTL_KCW_REQ_MAX)      /* every call that can run at once has room for its request */

typedef struct {
    int in, out;                                 /* pipes that do not block */
    bool up;                                     /* the HELLO of the Backend has come */
    bool over;                                   /* it has ended, and does not come back: another karidns-ctrl gets new pipes */
    const char *why;                             /* over: the Backend broke the rules; NULL: it closed the pipes */
    uint32_t ceiling;                            /* up: permissions-ceiling as the Backend has it */
    uint8_t *ib, *ob;
    size_t ilen, oat, olen;
    uint64_t strays;                             /* answers that no call waits for, dropped */
    void (*more)(void *arg, uint16_t op, uint8_t *tlv, size_t cap, size_t *len);      /* NULL, or what this process has to say in an OK answer of the Backend, behind its TLVs */
    void *arg;
} ctrl_kcw_t;

/* false: no memory */
bool ctrl_kcw_open(ctrl_kcw_t *k, int in, int out);
void ctrl_kcw_free(ctrl_kcw_t *k);
/* An operation of the Backend for call: its request is queued, or it is answered here with BACKEND_DOWN, TOO_LARGE or BUSY.  rights: of the peer, within the ceiling */
void ctrl_kcw_exec(ctrl_kcw_t *k, ctl_rpc_t *r, ctl_call_t *call, ctl_now_t now, const char *peer, uint32_t rights, const uint8_t *tlv, size_t len);
/* what has come: answers go to their calls */
void ctrl_kcw_read(ctrl_kcw_t *k, ctl_rpc_t *r, ctl_now_t now);
void ctrl_kcw_write(ctrl_kcw_t *k, ctl_rpc_t *r, ctl_now_t now);
static inline bool ctrl_kcw_waiting(const ctrl_kcw_t *k) { return !k->over && k->oat < k->olen; }      /* to be written */

#endif
