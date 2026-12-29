/*
 * ctrl_up.c - the connections of `karidns-ctrl serve` to the servers that this one takes zones from.  See ctrl_up.h.
 */
#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/capsicum.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <unistd.h>

#include "ctrl_up.h"

#define WAY_US (14 * CTL_SEC)                    /* for one pair of keys: attempts after 0, 3 and 9 s (7.1), and time for the answer to the last one */
#define LOCK_US (50 * CTL_MSEC)                  /* another karidns-ctrl has the lock: so long until the next look */
#define HELLO_US (15 * CTL_SEC)                  /* for the first answers of a session */
#define PAUSE_MIN CTL_SEC                        /* from the begin of one try to the begin of the next: this, and twice as long each time */
#define PAUSE_MAX (60 * CTL_SEC)
#define GOOD_US (60 * CTL_SEC)                   /* a session that has lasted so long was no failure */
#define SILENT_US (10 * CTL_SEC)                 /* something was sent, and nothing has come since: the other side may have been started again, and does not know the session any more */

typedef enum {
    ST_REST = 0,                                 /* nothing is tried: there is a session, or `again` has not come */
    ST_LOCK,                                     /* the lock of the pair of keys */
    ST_SHAKE,                                    /* HS1 is out */
    ST_HELLO,                                    /* there is a session, and HELLO is out */
    ST_ACK                                       /* the server has a new key, and KEY_NEXT_ACK is out */
} step_t;

struct ctrl_up {
    const ctrl_ups_t *e;
    char name[CTL_NAME_LEN];
    ctl_addr_t addr;
    int fd;
    /* the session in use */
    ctl_session_t *s;
    uint64_t since;                              /* it can be used since then */
    uint64_t sent;                               /* something that has to be answered went out then, and nothing has come since; 0: that is not so */
    /* the next one */
    step_t step;
    uint64_t again, pause;                       /* when the next try begins at the earliest */
    uint64_t until, look;                        /* of this step: its end, and the next look at the lock */
    int way;                                     /* CL_WAY_*: the pair of keys that is tried */
    st_key_t key;
    ctl_sigkey_t own[2];
    profile_t p;
    uint8_t *file;                               /* the profile as it was read */
    size_t file_len;
    int self;
    int lock;
    ctl_init_t in;
    ctl_sigkey_t server;
    ctl_session_t *next;
    uint32_t stream;                             /* HELLO, KEY_NEXT_ACK */
    uint8_t id[CTL_REQID_LEN];
    bool too_large;                              /* the way to it has a smaller MTU */
    char why[201];
};

static void because(ctrl_up_t *u, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void because(ctrl_up_t *u, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(u->why, sizeof(u->why), fmt, ap);
    va_end(ap);
}

/* === files ================================================================================================================================================== */

static void fd_close(int *fd) {
    if (*fd >= 0) close(*fd);
    *fd = -1;
}

/* name below dir, or dir itself (NULL) to read what is in it */
static bool dir_open(ctrl_ups_t *e, int dir, const char *name, int *fd) {
    cap_rights_t r;
    *fd = st_dir_open(dir, name ? name : ".", name != NULL, e->bad, sizeof(e->bad));
    if (*fd < 0) return false;
    cap_rights_init(&r, CAP_LOOKUP, CAP_READ, CAP_FSTAT);
    if (name) cap_rights_set(&r, CAP_WRITE, CAP_SEEK, CAP_CREATE, CAP_FTRUNCATE, CAP_FSYNC, CAP_FLOCK, CAP_RENAMEAT_SOURCE, CAP_RENAMEAT_TARGET, CAP_UNLINKAT);
    if (cap_rights_limit(*fd, &r) == 0 || errno == ENOSYS) return true;
    snprintf(e->bad, sizeof(e->bad), "the rights of a directory cannot be limited: %s", strerror(errno));
    return false;
}

void ctrl_ups_open(ctrl_ups_t *e, ctl_crypto_t *c, int dir) {
    struct timespec res;
    *e = (ctrl_ups_t){ .c = c, .dir = -1, .servers = -1, .seq = -1 };
    e->step = clock_getres(CLOCK_MONOTONIC, &res) == 0 && res.tv_nsec > 1000000 ? (uint64_t)res.tv_nsec / 1000 : CTL_MSEC;
    if (!dir_open(e, dir, NULL, &e->dir) || !dir_open(e, dir, "servers", &e->servers) || !dir_open(e, dir, "seq", &e->seq)) ctrl_ups_close(e);
}

void ctrl_ups_close(ctrl_ups_t *e) {
    fd_close(&e->dir);
    fd_close(&e->servers);
    fd_close(&e->seq);
}

/* the key of this host and the profile of the server, as they are now */
static bool identity(ctrl_up_t *u) {
    char err[200];
    if (u->e->seq < 0) {
        because(u, "%s", u->e->bad);
        return false;
    }
    int rc = cl_own_read(u->e->c, u->e->dir, &u->key, u->own);
    if (rc != CTL_OK) {
        because(u, rc == CTL_ERR_NOT_FOUND ? "there is no client.key in the state directory: `karidns-ctrl enroll` makes one" : "client.key cannot be used: it is damaged or cannot be read");
        return false;
    }
    rc = st_read(u->e->servers, u->name, PROFILE_MAX, &u->file, &u->file_len);
    if (rc != CTL_OK) {
        u->file = NULL;
        because(u, rc == CTL_ERR_NOT_FOUND ? "there is no profile of this name: `karidns-ctrl enroll` adds one" : "its profile cannot be read: %s", strerror(errno));
        return false;
    }
    if (!profile_get(&u->p, (const char *)u->file, u->file_len, err, sizeof(err))) {
        because(u, "its profile cannot be used: %s", err);
        return false;
    }
    return true;
}

/* The profile has changed.  A command can have changed it too since it was read, for example `rotate`, or is about to: then this one must not take its place, or the new key would be lost */
static bool profile_store_locked(ctrl_up_t *u) {
    uint8_t *b;
    size_t n;
    cj_out_t o;
    if (st_read(u->e->servers, u->name, PROFILE_MAX, &b, &n) != CTL_OK) return false;
    const bool same = n == u->file_len && memcmp(b, u->file, n) == 0;
    st_free(b, n);
    if (!same) return false;
    cj_out_init(&o, PROFILE_MAX);
    profile_put(&u->p, &o);
    const bool ok = !o.bad && st_write(u->e->servers, u->name, o.p, o.len) == CTL_OK;
    if (ok) {
        st_free(u->file, u->file_len);
        u->file = malloc(o.len);
        u->file_len = u->file ? o.len : 0;       /* (no memory: the next time it is not the same) */
        if (u->file) memcpy(u->file, o.p, o.len);
    }
    cj_out_free(&o);
    return ok;
}
static bool profile_store(ctrl_up_t *u) {
    if (flock(u->e->servers, LOCK_EX | LOCK_NB) != 0) return false;
    const bool ok = profile_store_locked(u);
    (void)flock(u->e->servers, LOCK_UN);
    return ok;
}

/* === the network ============================================================================================================================================== */

static void net_send(ctrl_up_t *u, const uint8_t *d, size_t len) {
    if (u->fd < 0 || send(u->fd, d, len, MSG_DONTWAIT) >= 0) return;     /* what fails is repeated like a lost datagram; an ICMP error can be sent by anybody and decides nothing */
    if (errno == EMSGSIZE) u->too_large = true;
}

static void send_cb(void *arg, const ctl_addr_t *to, const ctl_addr_t *from, const uint8_t *d, size_t len) {
    (void)to;
    (void)from;
    net_send(arg, d, len);
}

static void session_end(ctrl_up_t *u, ctl_session_t **s, uint64_t mono) {
    uint8_t d[CTL_DGRAM_MAX];
    if (!*s) return;
    ctl_conn_close(&(*s)->conn, CTL_CLOSE_DONE);
    const size_t n = ctl_session_tx(u->e->c, *s, mono, d);
    if (n) net_send(u, d, n);
    ctl_session_free(*s);
    free(*s);
    *s = NULL;
}

/* ... the one in use */
static void lost(ctrl_up_t *u, uint64_t mono) {
    if (!u->s) return;
    u->e->ended(u->e->arg, u);
    session_end(u, &u->s, mono);
    u->sent = 0;
}

/* === a handshake ================================================================================================================================================== */

static void unlock(ctrl_up_t *u) { fd_close(&u->lock); }

/* Nothing of the try is needed any more */
static void rest(ctrl_up_t *u, uint64_t mono) {
    session_end(u, &u->next, mono);
    unlock(u);
    ctl_init_free(&u->in);
    for (int i = 0; i < 2; i++) ctl_sig_free(&u->own[i]);
    ctl_sig_free(&u->server);
    OPENSSL_cleanse(&u->key, sizeof(u->key));
    if (u->file) st_free(u->file, u->file_len);
    u->file = NULL;
    u->file_len = 0;
    u->step = ST_REST;
}

static int save_last_sent(void *arg, uint64_t ts, uint64_t *mono) {
    ctrl_up_t *const u = arg;
    if (cl_seq_write(u->e->c, u->lock, ts) != CTL_OK) return CTL_ERR_IO;
    *mono = cl_now().mono;
    return CTL_OK;
}

/* The next pair of keys.  false: there is none left, or it cannot be used */
static bool way_next(ctrl_up_t *u, uint64_t mono) {
    const uint8_t *pk, *locator;
    unlock(u);
    ctl_init_free(&u->in);
    do u->way++; while (u->way < CL_WAYS && !cl_way(&u->p, &u->key, u->own, u->way, &u->self, &pk, &locator));
    if (u->way == CL_WAYS) {
        because(u, u->too_large ? "no answer: the datagrams are too large for the way to it" : "no answer: wrong address, firewall, a clock that is wrong, a key that is unknown or revoked, or it is down");
        return false;
    }
    if (u->self < 0) {
        because(u, "its profile belongs to another key than the one in client.key");
        return false;
    }
    if (ctl_init_connect(&u->in, u->e->c, &u->own[u->self], pk, locator) != CTL_OK) {
        because(u, "the key of the server in its profile cannot be used");
        return false;
    }
    u->in.remote = u->addr;                      /* (the local one is not known here, and is not checked anywhere) */
    u->in.send = send_cb;
    u->in.save_last_sent = save_last_sent;
    u->in.arg = u;
    u->lock = cl_seq_open(u->e->c, u->e->seq, u->own[u->self].h, u->in.server.h);
    if (u->lock < 0) {
        because(u, "the lock file in seq/ cannot be opened: %s", strerror(errno));
        return false;
    }
    u->step = ST_LOCK;
    u->look = 0;
    u->until = mono + WAY_US;
    return true;
}

static void begin(ctrl_up_t *u, uint64_t mono) {
    u->pause = u->pause == 0 ? PAUSE_MIN : u->pause * 2 < PAUSE_MAX ? u->pause * 2 : PAUSE_MAX;
    u->again = mono + u->pause;
    u->way = -1;
    u->too_large = false;
    if (!identity(u) || !way_next(u, mono)) rest(u, mono);
}

/* true: the lock is there, and HS1 can go */
static bool lock_try(ctrl_up_t *u, uint64_t mono) {
    if (mono < u->look) return false;
    u->look = mono + LOCK_US;
    if (flock(u->lock, LOCK_EX | LOCK_NB) != 0) {
        if (mono < u->until) return false;
        because(u, "another karidns-ctrl is connecting to it with the same key");
        rest(u, mono);
        return false;
    }
    u->in.last_sent = cl_seq_read(u->e->c, u->lock);
    u->step = ST_SHAKE;
    u->until = mono + WAY_US;
    return true;
}

static void shake(ctrl_up_t *u, ctl_now_t now) {
    uint64_t ahead = 0;
    if (now.mono >= u->until) {
        if (!way_next(u, now.mono)) rest(u, now.mono);
        return;
    }
    const int rc = ctl_init_tick(&u->in, now, &ahead);
    if (rc == CTL_OK) return;
    if (rc == CTL_ERR_LIMIT) because(u, "the last timestamp sent to it is %llu s ahead of this clock: `karidns-ctrl reset-clock` when the clock is right", (unsigned long long)(ahead / CTL_SEC));
    else because(u, rc == CTL_ERR_IO ? "the timestamp cannot be stored in seq/" : "the handshake cannot be made");
    rest(u, now.mono);
}

static bool ask(ctrl_up_t *u, uint64_t mono, uint16_t op, step_t step) {
    u->step = step;
    u->until = mono + HELLO_US;
    return ctl_rand(u->id, sizeof(u->id)) == CTL_OK && ctl_rpc_send(&u->next->conn, mono, op, u->id, (uint32_t)(HELLO_US / CTL_MSEC), NULL, 0, &u->stream) == CTL_OK;
}

/* HS2 was right */
static void shaken(ctrl_up_t *u, ctl_now_t now) {
    unlock(u);                                   /* the session exists: the next one may try (7.1 step 7) */
    u->next = calloc(1, sizeof(*u->next));
    if (!u->next || ctl_init_session(&u->in, u->next, now, u->e->step) != CTL_OK) {
        free(u->next);
        u->next = NULL;
        because(u, "out of memory");
        return rest(u, now.mono);
    }
    u->server = u->in.server;
    memset(&u->in.server, 0, sizeof(u->in.server));
    ctl_init_free(&u->in);
    if (cl_way_worked(&u->p, u->way)) (void)profile_store(u);            /* (not stored: the same way leads in the next time) */
    if (!ask(u, now.mono, CTL_OP_HELLO, ST_HELLO)) rest(u, now.mono);
}

/* The new session takes the place of the old one */
static void ready(ctrl_up_t *u, uint64_t mono) {
    lost(u, mono);
    u->s = u->next;
    u->next = NULL;
    u->since = mono;
    u->why[0] = '\0';
    rest(u, mono);
}

/* The answer to HELLO can have the next key of the server (10.2), which has to be stored before it is confirmed.  true: it is, and the confirmation is out */
static bool next_key(ctrl_up_t *u, uint64_t mono, const uint8_t *tlv, size_t len) {
    ctl_sigkey_t k;
    uint8_t locator[CTL_LOCATOR_LEN];
    if (ctl_next_key_check(u->e->c, u->next, &u->server, u->own[u->self].h, tlv, len, &k, locator) != 1) return false;      /* none, or one that is not signed by the old one */
    const bool known = cl_next_known(&u->p, k.pk, locator);
    ctl_sig_free(&k);
    return (known || profile_store(u)) && ask(u, mono, CTL_OP_KEY_NEXT_ACK, ST_ACK);
}

/* The first answers of a session */
static void greet(ctrl_up_t *u, uint64_t mono) {
    const uint16_t op = u->step == ST_HELLO ? CTL_OP_HELLO : CTL_OP_KEY_NEXT_ACK;
    ctl_env_t e;
    const uint8_t *body;
    uint16_t status;
    const int rc = ctl_rpc_recv(&u->next->conn, u->stream, &e, &body, &status);
    if (rc == 0 && mono < u->until && !ctl_session_expired(u->next, mono)) return;
    const bool ok = rc == 1 && e.op == op && memcmp(e.request_id, u->id, sizeof(u->id)) == 0 && !(e.flags & CTL_RPC_MORE);
    if (!ok) {
        because(u, "it ended the session before it said hello");
        return rest(u, mono);
    }
    if (u->step == ST_ACK) {
        if (e.status == CTL_ST_OK && cl_way_worked(&u->p, CL_WAY_NEXT)) (void)profile_store(u);
    } else if (e.status == CTL_ST_OK) {
        const uint32_t hello = u->stream;
        const bool more = next_key(u, mono, body, e.body_len);
        ctl_rpc_recv_done(&u->next->conn, hello, &e);
        if (more) return;
        return ready(u, mono);
    } else {
        because(u, "it does not answer HELLO: %s", ctl_status_name(e.status));
        return rest(u, mono);
    }
    ctl_rpc_recv_done(&u->next->conn, u->stream, &e);
    ready(u, mono);
}

/* === for the owner ================================================================================================================================================ */

ctrl_up_t *ctrl_up_new(const ctrl_ups_t *e, const char *profile, const ctl_addr_t *addr) {
    ctrl_up_t *const u = calloc(1, sizeof(*u));
    if (!u) return NULL;
    u->e = e;
    u->fd = u->lock = -1;
    u->addr = *addr;
    snprintf(u->name, sizeof(u->name), "%s", profile);
    because(u, "there is no way to its address");
    return u;
}

void ctrl_up_free(ctrl_up_t *u, uint64_t mono) {
    rest(u, mono);
    session_end(u, &u->s, mono);
    free(u);
}

bool ctrl_up_is(const ctrl_up_t *u, const char *profile, const ctl_addr_t *addr) { return ctl_addr_eq(&u->addr, addr) && (!profile || strcmp(u->name, profile) == 0); }

void ctrl_up_socket(ctrl_up_t *u, int fd, uint64_t mono) {
    u->fd = -1;                                  /* (what is said last does not go out over the new one) */
    rest(u, mono);
    lost(u, mono);
    u->fd = fd;
    u->again = u->pause = 0;
    if (fd < 0) because(u, "there is no way to its address");
}

void ctrl_up_datagram(ctrl_up_t *u, ctl_now_t now, const uint8_t *d, size_t len) {
    if (len && d[0] == CTL_DATA) {
        if (u->next && ctl_session_rx(u->e->c, u->next, now.mono, &u->addr, d, len) != CTL_RX_DROP) return;
        if (u->s && ctl_session_rx(u->e->c, u->s, now.mono, &u->addr, d, len) != CTL_RX_DROP) u->sent = 0;
    } else if (u->step == ST_SHAKE && ctl_init_datagram(&u->in, now, &u->addr, d, len) == 1) {
        shaken(u, now);
    }
}

void ctrl_up_turn(ctrl_up_t *u, ctl_now_t now) {
    if (u->s) {
        ctl_conn_tick(&u->s->conn, now.mono);
        if (now.mono - u->since >= GOOD_US) u->pause = 0;
        if (ctl_session_expired(u->s, now.mono)) {
            because(u, u->s->conn.closed ? "it has ended the session" : "it has become silent");
            lost(u, now.mono);
        }
    }
    if (u->fd < 0) return;
    const bool silent = u->s && !ctrl_up_alive(u, now.mono);
    if (u->step == ST_REST && now.mono >= u->again && (!u->s || silent || ctl_session_rekey_due(u->s, now.mono))) begin(u, now.mono);
    if (u->step == ST_LOCK && !lock_try(u, now.mono)) return;
    if (u->step == ST_SHAKE) shake(u, now);
    if (u->next) {
        ctl_conn_tick(&u->next->conn, now.mono);
        greet(u, now.mono);
    }
}

static uint64_t flush(ctrl_up_t *u, ctl_session_t *s, uint64_t mono) {
    uint8_t d[CTL_DGRAM_MAX];
    size_t n = 1;
    const uint64_t before = s->conn.last_eliciting, count = s->tx_pn;
    for (int k = 0; k < CTL_GOV_BATCH && (n = ctl_session_tx(u->e->c, s, mono, d)) > 0; k++) net_send(u, d, n);
    if (s == u->s && !u->sent && s->tx_pn != count && s->conn.last_eliciting != before) u->sent = mono;
    return n ? mono : ctl_conn_deadline(&s->conn, mono);
}

static uint64_t sooner(uint64_t a, uint64_t b) { return a < b ? a : b; }

uint64_t ctrl_up_flush(ctrl_up_t *u, uint64_t mono) {
    uint64_t t = UINT64_MAX;
    if (u->s) {
        t = sooner(flush(u, u->s, mono), u->s->last_rx + CTL_IDLE_TTL);
        t = sooner(t, u->s->created + CTL_MAX_AGE);
        if (u->sent && u->step == ST_REST) t = sooner(t, u->sent + SILENT_US > u->again ? u->sent + SILENT_US : u->again);
        if (u->step == ST_REST) t = sooner(t, u->s->created + CTL_REKEY_AGE > u->again ? u->s->created + CTL_REKEY_AGE : u->again);
    }
    if (u->next) t = sooner(t, sooner(flush(u, u->next, mono), u->until));
    if (u->fd < 0) return t;
    if (u->step == ST_REST && !u->s) t = sooner(t, u->again);
    if (u->step == ST_LOCK) t = sooner(t, u->look);
    if (u->step == ST_SHAKE) t = sooner(t, sooner(ctl_init_deadline(&u->in), u->until));
    return t;
}

ctl_conn_t *ctrl_up_conn(ctrl_up_t *u) { return u->s && !u->s->conn.closed ? &u->s->conn : NULL; }

bool ctrl_up_alive(const ctrl_up_t *u, uint64_t mono) { return u->s && !u->s->conn.closed && !(u->sent && mono - u->sent >= SILENT_US); }

const char *ctrl_up_why(const ctrl_up_t *u) { return u->why; }
