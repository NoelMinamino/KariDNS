#ifndef CTRL_SERVE_H
#define CTRL_SERVE_H

/*
 * ctrl_serve.h - `karidns-ctrl serve`: the protocol process of the remote control channel (docs/kdctl1-spec.md 14.3).  One thread, one kqueue, capability mode.
 * FreeBSD only.
 */

#include <limits.h>
#include <sys/types.h>

#include "../lib/dns_ctrl_admin.h"
#include "ctrl_bulk_reg.h"
#include "ctrl_kcw.h"
#include "ctrl_repl.h"
#include "ctrl_sub.h"
#include "ctl_txrec.h"
#include "ctrl_state.h"

struct kevent;

/* --- the admin socket (ctrl_admin.c) ---------------------------------------------------------------------------------------------------------------------- */
#define ADMIN_CONNS 8
#define ADMIN_OUT_MAX 262144
typedef enum { ADM_FREE = 0, ADM_COMMAND, ADM_ENROLL, ADM_FLUSH, ADM_CLOSING } admin_state_t;
typedef struct {
    admin_state_t state;
    int fd;
    bool asked;                                  /* enroll: PENDING was sent, and the answer is awaited */
    bool noted;                                  /* enroll: it was said that a client has a key that cannot be enrolled */
    bool writing;                                /* the filter for writing is there */
    uint64_t until;                              /* COMMAND: the line has to be there; CLOSING: something has to be read */
    size_t have;
    char in[CTRL_ADMIN_LINE_MAX];
    char *out;
    size_t out_cap, out_len, out_at;
    char name[CTL_NAME_LEN];                     /* enroll, revoke, remove: the peer */
    bool stored;                                 /* revoke, remove: `peers` was written */
    bool revoke;                                 /* it was revoke */
} admin_conn_t;

/* --- the process --------------------------------------------------------------------------------------------------------------------------------------------- */
typedef enum { FL_NONE = 0, FL_WANTED, FL_SENT } flush_state_t;
typedef struct ctrl_serve {
    /* from the arguments */
    char name[CTL_NAME_LEN];
    char state_dir[PATH_MAX];
    unsigned nsock;
    ctl_addr_t addr[CTL_TX_SOCKS];               /* as the manager bound them */
    pid_t manager;
    /* what is open */
    int kq, dir, replay;
    ctl_crypto_t *c;
    ctl_resp_t *r;
    bool fresh;                                  /* server.key was made by this start */
    /* the configuration */
    bool have_set;
    ctl_set_t set;
    ctl_set_rd_t set_rd;
    /* the pipe to the egress helper: the rest of a record of which a part has been written */
    uint8_t rest[CTL_TXREC_MAX];
    size_t rest_len, rest_at;
    bool rest_armed;
    flush_state_t flush;
    uint64_t flush_until;
    ctrl_bulk_reg_t bulk;
    ctrl_repl_t *repl;                           /* the feeds, and the pipes that their zones come over */
    bool repl_ended;                             /* they have ended */
    ctrl_subs_t *subs;                           /* the zones that this server takes from others, their pipes, and the sockets to the upstreams */
    bool subs_ended, subs_writing;               /* the pipes have ended; the filter for writing is there */
    /* the pipes to the Backend */
    ctrl_kcw_t kcw;
    bool kcw_writing;                            /* the filter for writing is there */
    uint64_t kcw_until;                          /* it has ended: until then the answers go out, and then this process ends; 0: it stands */
    struct { uint64_t at, strays; } stray;       /* when answers that nobody waits for were said last, and how many there were */
    uint64_t tx_full, tx_handshake, tx_session;  /* datagrams without room, and those that were handed over */
    /* reading */
    bool paused;                                 /* the governor: the UDP filters are off */
    unsigned turn;                               /* the socket whose turn it is */
    uint64_t next_check;                         /* of the sockets */
    uint64_t began;                              /* this process */
    unsigned rest_times;                         /* after work it rests so many times as long; 0: never */
    uint64_t rest_cpu, waited;                   /* the CPU time at the last rest, and how long it has waited for events since then */
    uint64_t received, writes;                   /* datagrams; writes of the state files */
    uint64_t pauses;                             /* how often the governor has stopped the reading */
    struct { uint64_t at, pauses, received, drops; } flood;      /* when that was said last (monotonic; 0: never), and the counters of then */
    admin_conn_t adm[ADMIN_CONNS];
    int adm_enroll;                              /* the connection that opened the window, -1: none */
    uint64_t window_id;                          /* `until` of the window that connection opened */
    char window_text[200];                       /* the last message about an enrollment: why the window has closed */
    bool over;
    int status;
} ctrl_serve_t;

/* the counters of this process, by name (ctrl_admin.c) */
void ctrl_counters(ctrl_serve_t *s, void (*put)(void *arg, const char *name, uint64_t v), void *arg);

/* the arguments after "serve"; 0, or the exit status */
int serve_args(int argc, char **argv, ctrl_serve_t *s);
/* everything up to and with the end; the exit status */
int serve_main(ctrl_serve_t *s);
/* one turn: waits for an event, or until something is due */
void serve_turn(ctrl_serve_t *s);
ctl_now_t serve_now(void);
void serve_end(ctrl_serve_t *s, int status);
/* the helper answers when everything before this has been sent or dropped; no answer within 1 s ends the process.  false: one is under way */
bool serve_flush(ctrl_serve_t *s);
void ctrl_log(int prio, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

void admin_accept(ctrl_serve_t *s);
void admin_event(ctrl_serve_t *s, const struct kevent *ev);
void admin_flushed(ctrl_serve_t *s);             /* the answer to serve_flush() */
void admin_tick(ctrl_serve_t *s, uint64_t mono); /* time limits, and what has become of the enrollment window */
uint64_t admin_deadline(const ctrl_serve_t *s);

#endif
