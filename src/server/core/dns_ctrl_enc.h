#ifndef DNS_CTRL_ENC_H
#define DNS_CTRL_ENC_H

/*
 * dns_ctrl_enc.h - the operations of the remote control channel on the wire (0.8 B1, docs/kdctl1-spec.md 12.2, 12.3): what a peer asks for, taken out of the TLVs of its request, and the
 * values of an answer as TLVs.  Only the form is here.  The operations fill the same structures for karictl and for a peer, and know neither of the two forms.
 *
 * The names of the values are the keys of `karictl stats -f json`; one that is inside an object there has the name of the object in front ("queries_udp").  A value more is a name more and
 * no other format.  Every function returns false when the answer has no room for all of it, and has written nothing then: the answer is CTL_ST_TOO_LARGE.
 */

#include "ctl_kcw.h"
#include "dns_ctrl_wire.h"
#include "dns_repl_link.h"
#include "dns_server_internal.h"

/* ---- requests ---- */
#define CTRL_OPT_FORCE 1u                  /* OPTIONS of RELOAD_ZONE */
#define CTRL_OPT_LOCAL 1u                  /* OPTIONS of ROLLBACK */
#define CTRL_PAGE_MAX 128                  /* zones in an answer to OBSPAGE: a message has 4,096 TLVs, and a row about 25 */
typedef struct {
  char zone[DNS_NAME_TEXT_SIZE];           /* in the normal form of dns_wire.h; "": none */
  char view[KARIDNS_VIEW_NAME_MAX];
  bool force;                              /* force or local */
  bool has_serial;
  uint32_t serial;                         /* only if the zone has this one */
  char pattern[256];                       /* "": every zone */
  char cursor[KARIDNS_OBSPAGE_CURSOR_MAX]; /* "": from the start */
  uint32_t limit;                          /* 1 to CTRL_PAGE_MAX */
} ctrl_args_t;
/* CTL_ST_OK, or CTL_ST_BAD_REQUEST with *why for the TEXT of the answer: something is missing, is not valid, or is nothing that this operation has.  A stale or unknown cursor is found later */
uint16_t ctrl_args_get(const ctrl_wire_req_t *q, ctrl_args_t *a, const char **why);

/* ---- answers ---- */
bool ctrl_enc_text(ctrl_wire_answer_t *a, const char *text);                 /* cut between two characters when it is too long: never false */
bool ctrl_enc_code(ctrl_wire_answer_t *a, const char *code);                 /* of docs/errors.md */
/* the reply of a command to karictl, "OK text\n" or "ERROR text\n", without the first word: TEXT, or nothing when there is no text */
bool ctrl_enc_reply(ctrl_wire_answer_t *a, const char *reply);
bool ctrl_enc_status(ctrl_wire_answer_t *a, const karidns_status_t *st);
/* dot: of the queries over TCP, those that came over TLS; -1: there is no TLS listener */
bool ctrl_enc_stats(ctrl_wire_answer_t *a, const karidns_stats_total_t *t, int64_t dot);
/* one zone as a RECORD */
bool ctrl_enc_zone(ctrl_wire_answer_t *a, const zone_observatory_snapshot_t *z);
/* a zone of OBSERVATORY without a view that is in so many of them that the RECORDs do not fit: what was written is taken back, and the TEXT says what to do.  CTL_ST_TOO_LARGE */
uint16_t ctrl_enc_too_many_views(ctrl_wire_answer_t *a);
bool ctrl_enc_cursor(ctrl_wire_answer_t *a, const char *cursor);             /* "": this was the last page, and nothing is written */
typedef struct {
  uint32_t serial, refresh, retry, expire;
  bool secondary, expired;                 /* expired: a secondary past its expire time.  What karictl says about it (how it answers, since when) is in the TEXT behind these values */
  bool database;                           /* then retry and expire are not known, and these are */
  const char *view, *result;
  int64_t source_id;
} ctrl_zonestatus_t;
bool ctrl_enc_zonestatus(ctrl_wire_answer_t *a, const ctrl_zonestatus_t *z);
/* the state of the database (KARIDNS_DB_STATE_*) as in STATUS, "state", for a caller that asks for nothing else */
bool ctrl_enc_dbstatus(ctrl_wire_answer_t *a, int state, int64_t ms, uint64_t unread, uint64_t dropped);
/* lines "a.b=value" (ipcd_format(), `store -k`): each a value, "a_b" */
bool ctrl_enc_lines(ctrl_wire_answer_t *a, const char *text);
/* lines "key=value key=value" (plug_format_status()): each a RECORD */
bool ctrl_enc_rows(ctrl_wire_answer_t *a, const char *text);
/* a feed that is taken or given, as a RECORD (REPLSTATUS) */
bool ctrl_enc_repl(ctrl_wire_answer_t *a, const repl_status_t *s, bool take);
/* reply: that of format_reload_reply().  The status of the answer, with DETAIL_CODE and TEXT */
uint16_t ctrl_enc_reload(ctrl_wire_answer_t *a, const config_reload_result_t *r, const char *reply);

#endif /* DNS_CTRL_ENC_H */
