#ifndef CTRL_CLIENT_H
#define CTRL_CLIENT_H

/*
 * ctrl_client.h - the client side of karidns-ctrl: its key, the profiles of its servers, the lock, and a session (docs/kdctl1-spec.md 7.1, 9, 10; docs/karidns-ctrl.md).
 * Portable (FreeBSD, Linux).
 *
 * The state directory, mode 0700:
 *     client.key         the key of this host, and the next one during a rotation (ctrl_state.h)
 *     servers/NAME       what is known about a server: a profile, one JSON object
 *     seq/<32 digits>    the last timestamp sent with this key to this server, and the lock of 7.1
 */

#include "ctrl_json.h"
#include "ctrl_state.h"

/* the exit status of every client command */
enum { CL_OK = 0, CL_NOT_OK = 1, CL_LOCAL = 2, CL_NO_ANSWER = 9 };

#define PROFILE_MAX 32768
typedef struct {
    char name[CTL_NAME_LEN];
    ctl_addr_t addr;
    uint8_t pk[CTL_PK_LEN], locator[CTL_LOCATOR_LEN];
    uint8_t key_fpr[CTL_FPR_LEN];                /* the own key that the locator belongs to */
    bool approved;
    bool have_next;                              /* the server's next key, stored and not yet confirmed (10.2) */
    uint8_t next_pk[CTL_PK_LEN], next_locator[CTL_LOCATOR_LEN];
    bool have_rotate;                            /* the own next key is known to the server, and was not used yet (10.1) */
    uint8_t rot_locator[CTL_LOCATOR_LEN], rot_fpr[CTL_FPR_LEN];
} profile_t;
bool profile_get(profile_t *p, const char *text, size_t n, char *err, size_t errlen);
void profile_put(const profile_t *p, cj_out_t *o);

/* "192.0.2.1", "192.0.2.1:954", "2001:db8::1", "[2001:db8::1]:954"; without a port: 954.  No names */
bool addr_parse(const char *text, ctl_addr_t *a);
void addr_text(const ctl_addr_t *a, char out[64]);

/* --- what the commands and the connections of `serve` to other servers (ctrl_up.h) have in common.  Nothing here waits, and nothing is said -------------------------------------- */

/* client.key in this directory, and the keys that it makes: own[1] only with k->have_next.  CTL_OK, CTL_ERR_NOT_FOUND, or another error; then there is no key to be freed */
int cl_own_read(ctl_crypto_t *c, int dir, st_key_t *k, ctl_sigkey_t own[2]);
/* The ways in to a server, in the order in which they are tried: with the new own key, with what is known, with the next key of the server.  false: there is no such way now.
 * *self: which of the own keys, -1: CL_WAY_NOW belongs to a key that this host does not have */
enum { CL_WAY_ROTATE = 0, CL_WAY_NOW, CL_WAY_NEXT, CL_WAYS };
bool cl_way(const profile_t *p, const st_key_t *k, const ctl_sigkey_t own[2], int way, int *self, const uint8_t **pk, const uint8_t **locator);
/* A session came about by this way, or (CL_WAY_NEXT) the server has heard that its next key is known.  true: the profile has changed */
bool cl_way_worked(profile_t *p, int way);
/* A next key of the server that was checked.  true: the profile has it already */
bool cl_next_known(profile_t *p, const uint8_t pk[CTL_PK_LEN], const uint8_t locator[CTL_LOCATOR_LEN]);
/* The file of seq/ for a pair of keys, which has the lock (flock()) and the last timestamp.  -1: errno */
int cl_seq_open(ctl_crypto_t *c, int seq, const uint8_t h_self[CTL_HASH_LEN], const uint8_t h_server[CTL_HASH_LEN]);
/* after the lock was taken: the one who had it before may have used a later one.  0: it is empty or damaged and says nothing; the server decides what is new (10.4) */
uint64_t cl_seq_read(ctl_crypto_t *c, int fd);
int cl_seq_write(ctl_crypto_t *c, int fd, uint64_t ts);                  /* CTL_OK: it is durable */

typedef struct {
    ctl_crypto_t *c;
    int dir, servers, seq;                       /* of the state directory */
    bool have_key;
    st_key_t key;
    ctl_sigkey_t own[2];                         /* the key of this host, and the next one */
    profile_t p, was;                            /* was: as it was read, or written, the last time */
    bool read;                                   /* there is one in servers/NAME */
    bool on_disk;                                /* the profile is servers/NAME; else it came over a descriptor */
    int out_fd;                                  /* where a changed profile goes; -1: nowhere */
    uint64_t end;                                /* of the whole run, monotonic */
    int lock;                                    /* the open file of seq/, -1: none */
    int sock;
    ctl_addr_t local;
    uint64_t step;                               /* of the clock */
    uint64_t refused;                            /* ICMP errors that came: anybody can send one, so they decide nothing */
    uint64_t too_large;                          /* datagrams that this host did not send: the way to the server has a smaller MTU */
    bool up;
    bool last;                                   /* the server has closed the session; what came before that can be read until the next cl_pump() */
    ctl_session_t s;
    ctl_sigkey_t server;                         /* the key that the server used in this session */
    int self;                                    /* the own key of this session: 0 or 1 */
    uint8_t instance[16];
    bool hello;                                  /* instance is known */
} client_t;

ctl_now_t cl_now(void);
void cl_say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));         /* a line on standard error */

/* Opens the state directory (NULL: $HOME/.karidns-ctrl, which is made) and the crypto library.  CL_OK or CL_LOCAL (said) */
int cl_open(client_t *cl, const char *state_dir, unsigned timeout_s);
void cl_free(client_t *cl);
/* client.key.  make: it is created if there is none */
int cl_key_load(client_t *cl, bool make);
int cl_key_save(client_t *cl);
int cl_profile_disk(client_t *cl, const char *name);
int cl_profile_fd(client_t *cl, int fd);
/* the profile has changed: servers/NAME, or a line on out_fd.  CL_OK or CL_LOCAL (said) */
int cl_profile_save(client_t *cl);

/* The socket, connected: afterwards nothing needs a destination.  Then the sandbox, where there is one */
int cl_connect(client_t *cl);
int cl_sandbox(client_t *cl);
/* A session with the server of the profile, by what is known in this order: a new own key, the present one, the next key of the server.  CL_OK, CL_NO_ANSWER or CL_LOCAL (said) */
int cl_session(client_t *cl);
/* The first request of a session: the instance of the server, and what a new server key needs (10.2) */
int cl_hello(client_t *cl);
/* Sends what waits, waits for a datagram until `until` at most, and takes what has come.  false: the session is over */
bool cl_pump(client_t *cl, uint64_t until);
/* st_write_all() to a program that reads: it has the rest of the time, and 2 s at least (what is said when the time is up) */
bool cl_out(const client_t *cl, int fd, const void *p, size_t n);
/* One request and its last answer; *body is of malloc().  A code of 12.6, or -1: the session ended or the time is up */
int cl_request(client_t *cl, uint16_t op, const uint8_t *tlv, size_t len, uint8_t **body, size_t *blen, void (*progress)(client_t *cl));
void cl_close(client_t *cl);
/* the lock of 7.1 for this pair of keys, and *last; CL_OK or CL_LOCAL (said) */
int cl_lock(client_t *cl, const uint8_t h_self[CTL_HASH_LEN], const uint8_t h_server[CTL_HASH_LEN], uint64_t *last);
void cl_unlock(client_t *cl);
void cl_no_answer(const client_t *cl);           /* the text of 7.1 step 8 */

/* the commands */
int cl_cmd_keygen(const char *state_dir, const char *name, const char *pubkey_out);
int cl_cmd_enroll(const char *state_dir, const char *server, const char *name, int out_fd, unsigned timeout_s);
int cl_cmd_rotate(const char *state_dir, const char *name, unsigned timeout_s);
int cl_cmd_reset_clock(const char *state_dir, const char *name, int profile_fd);
/* ctrl_call.c */
int cl_cmd_call(const char *state_dir, const char *name, int profile_fd, int out_fd, unsigned timeout_s);

#endif
