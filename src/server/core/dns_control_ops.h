#ifndef DNS_CONTROL_OPS_H
#define DNS_CONTROL_OPS_H

/*
 * dns_control_ops.h - the operations of the control channel (dns_control_ops.c), and what they share with the control thread that runs them (dns_control.c).  0.8 B1: moved out of
 * control_thread_func().
 *
 * karictl and a peer of karidns-ctrl run the same functions.  Only the answer differs: karictl gets its line or its structure, a peer a status and TLVs (dns_ctrl_enc.h).
 */

#include "dns_ctrl_enc.h"
#include "dns_ctrl_wire.h"
#include "dns_db_ingest.h"
#include "dns_server_internal.h"

typedef enum {
  CTRL_STATE_NEW,
  CTRL_STATE_AUTH_WAIT,
  CTRL_STATE_CMD_WAIT,
  CTRL_STATE_PARKED  /* B6a: `reload <zone>` of a database zone, waiting for the loader's answer (see db_ingest_reload) */
} ctrl_state_t;

typedef struct ctrl_client {
    uid_t uid;                /* of the peer when it connected (LOCAL_PEERCRED) */
  int fd;
  ctrl_state_t state;
  time_t connect_time;
  time_t last_active;
  char challenge[65];
  char key_name[128];     /* CMD_WAIT: the key that authenticated ("(main)" = the unnamed secret) */
  uint32_t perm;          /* CMD_WAIT: a copy of that key's CTLP_* mask; a reconfig does not change an open connection */
  char buf[1024];
  size_t buf_len;
  uint64_t req_id;       /* PARKED: the reload request this client waits for */
  time_t park_deadline;  /* PARKED: answer "timeout" at this time (db-reload-timeout) */
  uint8_t park_member;   /* PARKED: PARK_*: what the name is here when the database has no such zone (ctrl_member_answer()) */
  struct ctrl_client *next;
} ctrl_client_t;


#define CTL_REPLY_MS 10000
#define CTRL_RELOAD_REPLY_SIZE 1024
#define CTRL_PARK_MAX 32 /* parked clients: bounded, so the request rings never fill (dns_db_ingest.c) */

/* The request of a peer, and where its answer goes */
typedef struct {
  const ctrl_wire_req_t *q;
  ctrl_wire_answer_t *a;
  ctrl_args_t args;
  uint16_t status;                        /* CTL_ST_*, or CTRL_WIRE_LATER */
} ctrl_remote_t;

/* One line of karictl, after the check of the key's permissions; or the request of a peer, after the check of its rights: then remote is set, c is NULL and cfd -1 */
typedef struct {
  ctrl_remote_t *remote;
  ctrl_client_t *c;
  int cfd;                                /* c->fd */
  char *cmd, *arg, *view_arg;             /* NULL: not given */
  bool want_force;                        /* `reload <zone> force`, `rollback <zone> local` */
  bool all_force;                         /* `reload -force` */
} ctrl_cmd_t;
/* answers the client, or parks it (CTRL_STATE_PARKED); the caller closes the connection of one that is not parked */
void ctrl_command(const ctrl_cmd_t *x);
/* the operations for a peer of karidns-ctrl (ctrl_wire_exec_fn) */
uint16_t ctrl_remote_exec(void *arg, const ctrl_wire_req_t *q, ctrl_wire_answer_t *a);
/* the loader's answer to a `reload <zone>` that a peer waits for (false: it is none of those), and those whose db-reload-timeout is over */
bool ctrl_remote_result(const db_reload_result_t *r);
/* A `reload <zone>` that waits for the loader: the name is of no other zone here (PARK_ZONE), of a member of a catalog zone, which has been asked to transfer (PARK_MEMBER), or of
 * members in several views, and none was named (PARK_MEMBERS).  When the database has no such zone, the answer is that for the member; NULL: the loader's answer stands */
enum { PARK_ZONE = 0, PARK_MEMBER, PARK_MEMBERS };
const char *ctrl_member_answer(const db_reload_result_t *r, uint8_t member);
void ctrl_remote_timeouts(time_t now);

/* ---- of dns_control.c, for the operations (the control thread only) ---- */
extern ctrl_wire_t g_ctrl_wire;
extern int g_ctrl_parked;                 /* clients that wait for the loader: at most CTRL_PARK_MAX */
extern bool g_db_reload_force;            /* 0.7 WP7b: the full reload that is being run (or postponed) is `reload -force` */
void control_drop_clients(void);
bool ctl_send_until(int fd, const void *buf, size_t len, int64_t deadline_ms);
bool ctl_send_all(int fd, const void *buf, size_t len);
config_reload_result_t run_config_reload(bool skip_unchanged, bool ask_db, bool retry, uint64_t *db_rid);
void reload_wait_tls(config_reload_result_t *r);
bool notify_entry_first(zone_db_entry_t *entry);
bool notify_from_apex(const char *view, const char *zone, zdir_apex_t *ap, zone_ext_shared_t *sh);
bool notify_zone_by_name(const char *view, const char *zone);
int ctrl_trace_command(const char *cmd, const char *arg, const char *extra, char *reply, size_t n);
void auxlog_changed(void);

#endif /* DNS_CONTROL_OPS_H */
