#ifndef CTRL_BULK_REG_H
#define CTRL_BULK_REG_H

/*
 * ctrl_bulk_reg.h - the object types that peers can fetch from `karidns-ctrl serve` or bring to it, and the transfers that run (docs/kdctl1-spec.md 13).
 *
 * Version 1 registers no type, so every transfer is refused.  A type says how its objects are opened; everything else is done here: the rights, the limits, and the life of a transfer.
 * It belongs to its session.  When that ends, for whatever reason, the transfer ends before the session is freed (ctrl_bulk_session_end()), and the type hears of it.
 */

#include "ctl_bulk.h"
#include "ctl_session.h"

#define CTRL_BULK_TYPES 4
#define CTRL_BULK_XFERS (CTL_SESSIONS * CTL_MAX_BULK_STREAMS)

typedef struct {
    uint16_t type;                               /* object_type of 13.2 */
    uint32_t right_get, right_put;               /* a peer needs all of them, within the ceiling */
    uint64_t total_max;                          /* of an object that is brought */
    /* An object that a peer wants.  CTL_OK: d->chunk_size (at most what it was before the call), total_len, object_hash and chunk_root are filled in, io reads it, and end() comes later.
     * CTL_ERR_NOT_FOUND, CTL_ERR_BUSY, or another error, and end() does not come.  NULL: none can be fetched */
    int (*get_open)(void *arg, const char *peer, const uint8_t id[CTL_HASH_LEN], ctl_bulk_desc_t *d, ctl_bulk_io_t *io, void **obj);
    /* An object that a peer brings, as d describes it.  *have: so many chunks of exactly this object were kept (ctl_bulk_resume_at()); io reads and writes.  NULL: none can be brought */
    int (*put_open)(void *arg, const char *peer, const ctl_bulk_desc_t *d, ctl_bulk_io_t *io, void **obj, uint64_t *have);
    /* Once for every object that was opened; io is not called any more.  Only after CTL_BULK_COMPLETE is an object that was brought valid.  resume: the chunks below it can be kept */
    void (*end)(void *arg, void *obj, ctl_bulk_result_t result, uint64_t resume);
    void *arg;
} ctrl_bulk_type_t;

typedef struct {
    const ctl_session_t *s;
    const ctrl_bulk_type_t *t;
    void *obj;
    ctl_bulk_t b;
} ctrl_bulk_xfer_t;

typedef struct {
    ctl_crypto_t *c;
    const ctrl_bulk_type_t *type[CTRL_BULK_TYPES];
    unsigned ntypes;
    ctrl_bulk_xfer_t *x[CTRL_BULK_XFERS];        /* in any order, without gaps */
    unsigned n;
} ctrl_bulk_reg_t;

/* false: there is no place, or the type is there already.  t stays the caller's */
bool ctrl_bulk_register(ctrl_bulk_reg_t *g, const ctrl_bulk_type_t *t);
/* The bulk streams of a session: new ones are opened or refused, and those that run go on.  As ctl_resp_cb_t.bulk.  rights: of the peer, within the ceiling */
void ctrl_bulk_serve(ctrl_bulk_reg_t *g, ctl_session_t *s, const char *peer, uint32_t rights, ctl_now_t now);
/* As ctl_resp_cb_t.session_end */
void ctrl_bulk_session_end(ctrl_bulk_reg_t *g, const ctl_session_t *s);

#endif
