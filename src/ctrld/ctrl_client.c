/*
 * ctrl_client.c - the client side of karidns-ctrl (docs/kdctl1-spec.md 7.1, 9.2, 10).  See ctrl_client.h.
 */
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/crypto.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/capsicum.h>
#endif

#include "../lib/dns_ctrl_admin.h"
#include "../lib/dns_portable.h"
#include "ctl_txrec.h"
#include "ctrl_client.h"

#define SEQ_LEN 16                               /* the timestamp, and the first 8 octets of its hash */

ctl_now_t cl_now(void) {
    struct timespec m, w;
    clock_gettime(CLOCK_MONOTONIC, &m);
    clock_gettime(CLOCK_REALTIME, &w);
#ifdef KARIDNS_CTRL_TEST
    const char *const shift = getenv("KARIDNS_CTRL_CLOCK");              /* seconds: a client whose clock is wrong (docs/kdctl1-spec.md 18.1, G1) */
    if (shift) w.tv_sec += strtol(shift, NULL, 10);
#endif
    return (ctl_now_t){ (uint64_t)m.tv_sec * CTL_SEC + (uint64_t)m.tv_nsec / 1000, (uint64_t)w.tv_sec * CTL_SEC + (uint64_t)w.tv_nsec / 1000 };
}

void cl_say(const char *fmt, ...) {
    va_list ap;
    fputs("karidns-ctrl: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

/* === addresses and profiles ================================================================================================================================================= */

bool addr_parse(const char *text, ctl_addr_t *a) {
    char t[80];
    const char *port = NULL;
    memset(a, 0, sizeof(*a));
    if (snprintf(t, sizeof(t), "%s", text) >= (int)sizeof(t)) return false;
    char *host = t, *const colon = strchr(t, ':');
    if (t[0] == '[') {
        char *const end = strchr(t, ']');
        if (!end || (end[1] && end[1] != ':')) return false;
        port = end[1] ? end + 2 : NULL;
        *end = '\0';
        host = t + 1;
    } else if (colon && !strchr(colon + 1, ':')) {                       /* one colon: an IPv4 address and a port */
        *colon = '\0';
        port = colon + 1;
    }
    long n = CTRL_DEFAULT_PORT;
    if (port) {
        char *end;
        n = isdigit((unsigned char)*port) ? strtol(port, &end, 10) : 0;
        if (n < 1 || n > 65535 || *end) return false;
    }
    a->port = (uint16_t)n;
    a->family = t[0] != '[' && inet_pton(AF_INET, host, a->addr) == 1 ? 4 : inet_pton(AF_INET6, host, a->addr) == 1 ? 6 : 0;
    return a->family && ctl_tx_address_ok(a);
}

void addr_text(const ctl_addr_t *a, char out[64]) {
    char t[INET6_ADDRSTRLEN] = "?";
    inet_ntop(a->family == 4 ? AF_INET : AF_INET6, a->addr, t, sizeof(t));
    snprintf(out, 64, a->family == 4 ? "%s:%u" : "[%s]:%u", t, (unsigned)a->port);
}

static bool member_hex(const cj_doc_t *d, int in, const char *key, uint8_t *out, size_t n) {
    const cj_member_t *const m = cj_get(d, in, key);
    return m && m->type == CJ_STRING && cj_unhex(m->str, out, n);
}

static bool member_pk(const cj_doc_t *d, int in, const char *key, uint8_t out[CTL_PK_LEN]) {
    const cj_member_t *const m = cj_get(d, in, key);
    return m && m->type == CJ_STRING && cj_unbase64(m->str, m->len, out, CTL_PK_LEN) == CTL_PK_LEN;
}

bool profile_get(profile_t *p, const char *text, size_t n, char *err, size_t errlen) {
    cj_doc_t d;
    const char *bad = NULL;
    memset(p, 0, sizeof(*p));
    if (!cj_parse(&d, text, n, err, errlen)) {
        cj_free(&d);
        return false;
    }
    static const char *const KNOWN[] = { "v", "name", "addr", "pk", "locator", "key_fpr", "approved", "next", "rotate" };
    for (int i = 0; i < d.n && !bad; i++) {
        bool known = d.m[i].in >= 0;
        for (size_t k = 0; !known && k < sizeof(KNOWN) / sizeof(KNOWN[0]); k++) known = strcmp(d.m[i].key, KNOWN[k]) == 0;
        if (!known) bad = "a member that this version does not know";
    }
    const cj_member_t *m = cj_get(&d, -1, "v");
    if (!m || m->type != CJ_NUMBER || m->num != 1) bad = "\"v\" is not 1";
    m = cj_get(&d, -1, "name");
    if (!bad && (!m || m->type != CJ_STRING || !ctl_name_ok(m->str))) bad = "\"name\"";
    if (!bad) snprintf(p->name, sizeof(p->name), "%s", m->str);
    m = cj_get(&d, -1, "addr");
    if (!bad && (!m || m->type != CJ_STRING || !addr_parse(m->str, &p->addr))) bad = "\"addr\"";
    if (!bad && !member_pk(&d, -1, "pk", p->pk)) bad = "\"pk\"";
    if (!bad && !member_hex(&d, -1, "locator", p->locator, sizeof(p->locator))) bad = "\"locator\"";
    if (!bad && !member_hex(&d, -1, "key_fpr", p->key_fpr, sizeof(p->key_fpr))) bad = "\"key_fpr\"";
    m = cj_get(&d, -1, "approved");
    if (!bad && (!m || m->type != CJ_BOOL)) bad = "\"approved\"";
    if (!bad) p->approved = m->on;
    m = cj_get(&d, -1, "next");
    if (!bad && m) {
        const int in = cj_index(&d, m);
        p->have_next = m->type == CJ_OBJECT && member_pk(&d, in, "pk", p->next_pk) && member_hex(&d, in, "locator", p->next_locator, sizeof(p->next_locator));
        if (!p->have_next) bad = "\"next\"";
    }
    m = cj_get(&d, -1, "rotate");
    if (!bad && m) {
        const int in = cj_index(&d, m);
        p->have_rotate = m->type == CJ_OBJECT && member_hex(&d, in, "locator", p->rot_locator, sizeof(p->rot_locator)) && member_hex(&d, in, "key_fpr", p->rot_fpr, sizeof(p->rot_fpr));
        if (!p->have_rotate) bad = "\"rotate\"";
    }
    cj_free(&d);
    if (bad) snprintf(err, errlen, "%s is missing or not valid", bad);
    return !bad;
}

void profile_put(const profile_t *p, cj_out_t *o) {
    char a[64];
    addr_text(&p->addr, a);
    cj_open(o, NULL, '{');
    cj_u64(o, "v", 1);
    cj_str(o, "name", p->name, strlen(p->name));
    cj_str(o, "addr", a, strlen(a));
    cj_base64(o, "pk", p->pk, sizeof(p->pk));
    cj_hex(o, "locator", p->locator, sizeof(p->locator));
    cj_hex(o, "key_fpr", p->key_fpr, sizeof(p->key_fpr));
    cj_bool(o, "approved", p->approved);
    if (p->have_next) {
        cj_open(o, "next", '{');
        cj_base64(o, "pk", p->next_pk, sizeof(p->next_pk));
        cj_hex(o, "locator", p->next_locator, sizeof(p->next_locator));
        cj_close(o, '}');
    }
    if (p->have_rotate) {
        cj_open(o, "rotate", '{');
        cj_hex(o, "locator", p->rot_locator, sizeof(p->rot_locator));
        cj_hex(o, "key_fpr", p->rot_fpr, sizeof(p->rot_fpr));
        cj_close(o, '}');
    }
    cj_close(o, '}');
    cj_raw(o, "\n");
}

/* === files ========================================================================================================================================================================== */

int cl_open(client_t *cl, const char *state_dir, unsigned timeout_s) {
    char def[1024], err[1300];
    const struct rlimit none = { 0, 0 };
    struct timespec res;
    memset(cl, 0, sizeof(*cl));
    cl->dir = cl->servers = cl->seq = cl->lock = cl->sock = cl->out_fd = -1;
    cl->end = cl_now().mono + timeout_s * CTL_SEC;
    cl->step = clock_getres(CLOCK_MONOTONIC, &res) == 0 && res.tv_nsec > 1000000 ? (uint64_t)res.tv_nsec / 1000 : CTL_MSEC;
    (void)setrlimit(RLIMIT_CORE, &none);
    if (!state_dir) {
        const char *const home = getenv("HOME");
        if (!home || home[0] != '/' || snprintf(def, sizeof(def), "%s/.karidns-ctrl", home) >= (int)sizeof(def)) {
            cl_say("HOME is not set: give the state directory with --state-dir");
            return CL_LOCAL;
        }
        state_dir = def;
    }
    cl->dir = st_dir_open(AT_FDCWD, state_dir, true, err, sizeof(err));
    if (cl->dir >= 0) cl->servers = st_dir_open(cl->dir, "servers", true, err, sizeof(err));
    if (cl->servers >= 0) cl->seq = st_dir_open(cl->dir, "seq", true, err, sizeof(err));
    if (cl->seq < 0) {
        cl_say("%s", err);
        return CL_LOCAL;
    }
    (void)ctl_crypto_new(&cl->c);
    if (cl->c && ctl_crypto_has_pq(cl->c)) return CL_OK;
    cl_say(cl->c ? "%s has no ML-KEM-1024 and ML-DSA-87: OpenSSL 3.5 or later is needed" : "%s cannot be used", OpenSSL_version(OPENSSL_VERSION));
    return CL_LOCAL;
}

static void fd_close(int *fd) {
    if (*fd >= 0) close(*fd);
    *fd = -1;
}

void cl_free(client_t *cl) {
    cl_close(cl);
    cl_unlock(cl);
    fd_close(&cl->sock);
    fd_close(&cl->seq);
    fd_close(&cl->servers);
    fd_close(&cl->dir);
    ctl_sig_free(&cl->own[0]);
    ctl_sig_free(&cl->own[1]);
    ctl_sig_free(&cl->server);
    ctl_crypto_free(cl->c);
    OPENSSL_cleanse(cl, sizeof(*cl));
}

int cl_key_save(client_t *cl) {
    uint8_t f[ST_KEY_LEN];
    int rc = st_key_put(cl->c, f, ST_CLIENT_KEY, cl->key.seed, cl->key.have_next ? cl->key.next : NULL);
    if (rc == CTL_OK) rc = st_write(cl->dir, "client.key", f, sizeof(f));
    OPENSSL_cleanse(f, sizeof(f));
    if (rc == CTL_OK) return CL_OK;
    cl_say("client.key cannot be written: %s", strerror(errno));
    return CL_LOCAL;
}

static int key_read(ctl_crypto_t *c, int dir, st_key_t *k) {
    uint8_t *b;
    size_t n;
    int rc = st_read(dir, "client.key", ST_KEY_LEN, &b, &n);
    if (rc != CTL_OK) return rc;
    rc = st_key_get(c, b, n, ST_CLIENT_KEY, k);
    st_free(b, n);
    return rc;
}

static int keys_make(ctl_crypto_t *c, const st_key_t *k, ctl_sigkey_t own[2]) {
    int rc = ctl_sig_from_seed(c, k->seed, &own[0]);
    if (rc == CTL_OK && k->have_next) rc = ctl_sig_from_seed(c, k->next, &own[1]);
    if (rc != CTL_OK) ctl_sig_free(&own[0]);
    return rc;
}

int cl_own_read(ctl_crypto_t *c, int dir, st_key_t *k, ctl_sigkey_t own[2]) {
    const int rc = key_read(c, dir, k);
    return rc == CTL_OK ? keys_make(c, k, own) : rc;
}

/* client.key is read, changed and written under this lock */
static bool key_lock(client_t *cl) {
    int rc;
    while ((rc = flock(cl->dir, LOCK_EX)) != 0 && errno == EINTR) { }
    if (rc != 0) cl_say("the state directory cannot be locked: %s", strerror(errno));
    return rc == 0;
}

/* The first key.  Under a lock: two processes that both find none would make two, and one of them would go on with a key that is on no disk.  *said: why it did not work */
static int key_make(client_t *cl, bool *said) {
    int rc;
    if (!key_lock(cl)) {
        *said = true;
        return CTL_ERR_IO;
    }
    rc = key_read(cl->c, cl->dir, &cl->key);     /* (another process may have been faster) */
    if (rc == CTL_ERR_NOT_FOUND) {
        rc = ctl_rand(cl->key.seed, sizeof(cl->key.seed));
        if (rc == CTL_OK && cl_key_save(cl) != CL_OK) {
            *said = true;
            rc = CTL_ERR_IO;
        }
    }
    (void)flock(cl->dir, LOCK_UN);
    return rc;
}

int cl_key_load(client_t *cl, bool make) {
    bool said = false;
    int rc = key_read(cl->c, cl->dir, &cl->key);
    if (rc == CTL_ERR_NOT_FOUND && !make) {
        cl_say("there is no client.key in the state directory: `karidns-ctrl enroll` or `karidns-ctrl keygen` makes one");
        return CL_LOCAL;
    }
    if (rc == CTL_ERR_NOT_FOUND) rc = key_make(cl, &said);
    if (said) return CL_LOCAL;
    if (rc == CTL_OK) rc = keys_make(cl->c, &cl->key, cl->own);
    if (rc != CTL_OK) {
        cl_say("client.key cannot be used: it is damaged or cannot be read");
        return CL_LOCAL;
    }
    cl->have_key = true;
    return CL_OK;
}

static int profile_take(client_t *cl, const char *text, size_t n, const char *what) {
    char err[200];
    if (profile_get(&cl->p, text, n, err, sizeof(err))) return CL_OK;
    cl_say("the profile %s cannot be used: %s", what, err);
    return CL_LOCAL;
}

int cl_profile_disk(client_t *cl, const char *name) {
    uint8_t *b;
    size_t n;
    cl->on_disk = true;
    if (!ctl_name_ok(name) || name[0] == '.') {
        cl_say("%s is not a name: 1 to 63 characters of A-Z a-z 0-9 . _ -, and no dot at the start", name);
        return CL_LOCAL;
    }
    int rc = st_read(cl->servers, name, PROFILE_MAX, &b, &n);
    if (rc != CTL_OK) {
        cl_say(rc == CTL_ERR_NOT_FOUND ? "there is no server %s here: `karidns-ctrl enroll` adds one" : "servers/%s cannot be read", name);
        return CL_LOCAL;
    }
    rc = profile_take(cl, (const char *)b, n, name);
    st_free(b, n);
    cl->read = rc == CL_OK;
    cl->was = cl->p;
    return rc;
}

int cl_profile_fd(client_t *cl, int fd) {
    char *const b = malloc(PROFILE_MAX);
    size_t n = 0;
    ssize_t k = b ? 1 : -1;
    while (k > 0 && n < PROFILE_MAX) {
        k = read(fd, b + n, PROFILE_MAX - n);
        if (k < 0 && errno == EINTR) k = 1;
        else if (k > 0) n += (size_t)k;
    }
    int rc = CL_LOCAL;
    if (k != 0) cl_say("the profile cannot be read from descriptor %d: %s", fd, k < 0 ? strerror(errno) : "it is too long");
    else rc = profile_take(cl, b, n, "of --profile-fd");
    st_free((uint8_t *)b, PROFILE_MAX);
    return rc;
}

bool cl_out(const client_t *cl, int fd, const void *p, size_t n) {
    const uint64_t least = cl_now().mono + 2 * CTL_SEC;
    return st_write_all(fd, p, n, cl->end > least ? cl->end : least);
}

/* `serve` can have changed the profile since it was read (ctrl_up.c): what this run has changed goes into what is there now.  Only under the lock */
static void profile_merge(client_t *cl) {
    profile_t now, *const p = &cl->p;
    const profile_t *const was = &cl->was;
    uint8_t *b;
    size_t n;
    char err[200];
    if (!cl->read || st_read(cl->servers, p->name, PROFILE_MAX, &b, &n) != CTL_OK) return;
    const bool ok = profile_get(&now, (const char *)b, n, err, sizeof(err));
    st_free(b, n);
    if (!ok) return;
    if (memcmp(p->pk, was->pk, sizeof(p->pk)) == 0) memcpy(p->pk, now.pk, sizeof(p->pk));
    if (memcmp(p->locator, was->locator, sizeof(p->locator)) == 0) memcpy(p->locator, now.locator, sizeof(p->locator));
    if (memcmp(p->key_fpr, was->key_fpr, sizeof(p->key_fpr)) == 0) memcpy(p->key_fpr, now.key_fpr, sizeof(p->key_fpr));
    if (p->have_next == was->have_next && memcmp(p->next_locator, was->next_locator, sizeof(p->next_locator)) == 0) {
        p->have_next = now.have_next;
        memcpy(p->next_pk, now.next_pk, sizeof(p->next_pk));
        memcpy(p->next_locator, now.next_locator, sizeof(p->next_locator));
    }
    if (p->have_rotate == was->have_rotate && memcmp(p->rot_locator, was->rot_locator, sizeof(p->rot_locator)) == 0) {
        p->have_rotate = now.have_rotate;
        memcpy(p->rot_locator, now.rot_locator, sizeof(p->rot_locator));
        memcpy(p->rot_fpr, now.rot_fpr, sizeof(p->rot_fpr));
    }
    p->approved = p->approved || now.approved;
}

int cl_profile_save(client_t *cl) {
    cj_out_t o;
    bool ok = true, locked = false;
    if (cl->on_disk) {                           /* from here to the write nobody else changes it */
        while (!(locked = flock(cl->servers, LOCK_EX) == 0) && errno == EINTR) { }
        ok = locked;
        if (ok) profile_merge(cl);
    }
    cj_out_init(&o, PROFILE_MAX);
    profile_put(&cl->p, &o);
    ok = ok && !o.bad;
    if (ok && cl->on_disk) ok = st_write(cl->servers, cl->p.name, o.p, o.len) == CTL_OK;
    if (ok && cl->on_disk) {
        cl->read = true;
        cl->was = cl->p;
    }
    if (locked) {
        const int e = errno;
        (void)flock(cl->servers, LOCK_UN);
        errno = e;
    }
    if (ok && cl->out_fd >= 0) ok = cl_out(cl, cl->out_fd, o.p, o.len);
    if (ok && !cl->on_disk && cl->out_fd < 0) cl_say("WARNING: the profile of %s has changed, and there is no --profile-out-fd to give it to", cl->p.name);
    if (!ok) cl_say("the profile of %s cannot be written: %s", cl->p.name, strerror(errno));
    cj_out_free(&o);
    return ok ? CL_OK : CL_LOCAL;
}

/* === the lock and last_sent (7.1 steps 1 and 2) ========================================================================================================================================= */

static int seq_name(ctl_crypto_t *c, const uint8_t *h_self, const uint8_t *h_server, char out[33]) {
    static const char LABEL[] = "KDCTL-v1 lock";
    uint8_t h[CTL_HASH_LEN];
    const ctl_iov_t v[] = { { LABEL, sizeof(LABEL) - 1 }, { h_self, CTL_HASH_LEN }, { h_server, CTL_HASH_LEN } };
    const int rc = ctl_hash(c, v, 3, h);
    for (int i = 0; i < 16; i++) snprintf(out + 2 * i, 3, "%02x", h[i]);
    return rc;
}

int cl_seq_open(ctl_crypto_t *c, int seq, const uint8_t h_self[CTL_HASH_LEN], const uint8_t h_server[CTL_HASH_LEN]) {
    char name[33];
    return seq_name(c, h_self, h_server, name) == CTL_OK ? openat(seq, name, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600) : -1;
}

uint64_t cl_seq_read(ctl_crypto_t *c, int fd) {
    uint8_t b[SEQ_LEN], h[CTL_HASH_LEN];
    return pread(fd, b, sizeof(b), 0) == SEQ_LEN && ctl_hash1(c, b, 8, h) == CTL_OK && memcmp(h, b + 8, 8) == 0 ? ctl_get64(b) : 0;
}

int cl_seq_write(ctl_crypto_t *c, int fd, uint64_t ts) {
    uint8_t b[SEQ_LEN], h[CTL_HASH_LEN];
    ctl_put64(b, ts);
    if (ctl_hash1(c, b, 8, h) != CTL_OK) return CTL_ERR_IO;
    memcpy(b + 8, h, 8);
    return pwrite(fd, b, sizeof(b), 0) == SEQ_LEN && fsync(fd) == 0 ? CTL_OK : CTL_ERR_IO;             /* in place: the lock is on this file */
}

int cl_lock(client_t *cl, const uint8_t h_self[CTL_HASH_LEN], const uint8_t h_server[CTL_HASH_LEN], uint64_t *last) {
    cl_unlock(cl);
    *last = 0;
    if ((cl->lock = cl_seq_open(cl->c, cl->seq, h_self, h_server)) < 0) {
        cl_say("the lock file in seq/ cannot be opened: %s", strerror(errno));
        return CL_LOCAL;
    }
    while (flock(cl->lock, LOCK_EX | LOCK_NB) != 0) {
        if ((errno != EWOULDBLOCK && errno != EINTR) || cl_now().mono >= cl->end) {
            cl_say("another karidns-ctrl is connecting to the same server with the same key, and the time is up");
            cl_unlock(cl);
            return CL_LOCAL;
        }
        nanosleep(&(struct timespec){ 0, 50000000 }, NULL);
    }
    *last = cl_seq_read(cl->c, cl->lock);
    return CL_OK;
}

void cl_unlock(client_t *cl) { fd_close(&cl->lock); }

static int save_last_sent(void *arg, uint64_t ts, uint64_t *mono) {
    client_t *const cl = arg;
    if (cl_seq_write(cl->c, cl->lock, ts) != CTL_OK) return CTL_ERR_IO;
    *mono = cl_now().mono;
    return CTL_OK;
}

/* === the network ============================================================================================================================================================================ */

int cl_connect(client_t *cl) {
    const ctl_addr_t *const a = &cl->p.addr;
    struct sockaddr_storage ss;
    socklen_t sl;
    char t[64];
    const int on = 1;
    memset(&ss, 0, sizeof(ss));
    if (a->family == 4) {
        struct sockaddr_in *const x = (struct sockaddr_in *)(void *)&ss;
        x->sin_family = AF_INET;
        x->sin_port = htons(a->port);
        memcpy(&x->sin_addr, a->addr, 4);
        sl = sizeof(*x);
    } else {
        struct sockaddr_in6 *const x = (struct sockaddr_in6 *)(void *)&ss;
        x->sin6_family = AF_INET6;
        x->sin6_port = htons(a->port);
        memcpy(&x->sin6_addr, a->addr, 16);
        sl = sizeof(*x);
    }
    cl->sock = kari_socket_nonblock(ss.ss_family, SOCK_DGRAM);
    /* The IP layer must make no fragments (RFC 8085 3.2) */
#if defined(IP_DONTFRAG)
    if (cl->sock >= 0 && a->family == 4) (void)setsockopt(cl->sock, IPPROTO_IP, IP_DONTFRAG, &on, sizeof(on));
#elif defined(IP_MTU_DISCOVER)
    const int pmtu = IP_PMTUDISC_DO;
    if (cl->sock >= 0 && a->family == 4) (void)setsockopt(cl->sock, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu, sizeof(pmtu));
#endif
#ifdef IPV6_DONTFRAG
    if (cl->sock >= 0 && a->family == 6) (void)setsockopt(cl->sock, IPPROTO_IPV6, IPV6_DONTFRAG, &on, sizeof(on));
#endif
    /* A bulk window that arrives while a chunk is hashed and written: FreeBSD gives 42 KB unasked, and refuses what is above its limit (1.8 MB as installed) instead of giving less */
    for (int size = 1 << 20; cl->sock >= 0 && size > 1 << 16 && setsockopt(cl->sock, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) != 0; size /= 2) {}
    if (cl->sock < 0 || connect(cl->sock, (const struct sockaddr *)&ss, sl) != 0) {
        addr_text(a, t);
        cl_say("%s cannot be reached: %s", t, strerror(errno));
        return CL_LOCAL;
    }
    sl = sizeof(ss);
    cl->local = (ctl_addr_t){ .family = a->family };
    if (getsockname(cl->sock, (struct sockaddr *)&ss, &sl) != 0) return CL_OK;                 /* (the own address is not checked anywhere) */
    if (a->family == 4) {
        cl->local.port = ntohs(((const struct sockaddr_in *)(const void *)&ss)->sin_port);
        memcpy(cl->local.addr, &((const struct sockaddr_in *)(const void *)&ss)->sin_addr, 4);
    } else {
        cl->local.port = ntohs(((const struct sockaddr_in6 *)(const void *)&ss)->sin6_port);
        memcpy(cl->local.addr, &((const struct sockaddr_in6 *)(const void *)&ss)->sin6_addr, 16);
    }
    return CL_OK;
}

/* From here on this process parses what a network sends, with its key in memory: it needs its socket, its directory and the three standard descriptors, and nothing else.
 * Linux has no Capsicum: there it goes on without a sandbox (docs/karidns-ctrl.md) */
int cl_sandbox(client_t *cl) {
    const time_t now = time(NULL);
    struct tm tm;
    uint8_t r[16];
    if (!gmtime_r(&now, &tm) || !strerror(ENOENT)[0] || ctl_rand(r, sizeof(r)) != CTL_OK || ctl_rand_reseed() != CTL_OK) {
        cl_say("the random number generator does not start");
        return CL_LOCAL;
    }
#if defined(__FreeBSD__) && !defined(SANITIZER_BUILD)
    cap_rights_t dir, net;
    cap_rights_init(&dir, CAP_LOOKUP, CAP_READ, CAP_WRITE, CAP_SEEK, CAP_CREATE, CAP_FTRUNCATE, CAP_FSYNC, CAP_FSTAT, CAP_FLOCK, CAP_RENAMEAT_SOURCE, CAP_RENAMEAT_TARGET, CAP_UNLINKAT);
    cap_rights_init(&net, CAP_SEND, CAP_RECV, CAP_EVENT);
    const bool ok = cap_rights_limit(cl->dir, &dir) == 0 && cap_rights_limit(cl->servers, &dir) == 0 && cap_rights_limit(cl->seq, &dir) == 0 && cap_rights_limit(cl->sock, &net) == 0 && cap_enter() == 0;
    if (!ok && errno != ENOSYS) {
        cl_say("cannot enter capability mode: %s", strerror(errno));
        return CL_LOCAL;
    }
#else
    (void)cl;
#endif
    return CL_OK;
}

static void net_send(client_t *cl, const uint8_t *d, size_t len) {
    if (send(cl->sock, d, len, 0) >= 0) return;
    if (errno == ECONNREFUSED) cl->refused++;    /* an ICMP error; what else fails is repeated like a lost datagram */
    else if (errno == EMSGSIZE) cl->too_large++;
}

static void send_cb(void *arg, const ctl_addr_t *to, const ctl_addr_t *from, const uint8_t *d, size_t len) {
    (void)to;
    (void)from;
    net_send(arg, d, len);
}

/* the next datagram, waiting until `until` at most; 0: none.  buf: CTL_DGRAM_RX_MAX + 1 octets */
static size_t net_recv(client_t *cl, uint64_t until, uint8_t *buf) {
    struct pollfd p = { .fd = cl->sock, .events = POLLIN };
    const uint64_t now = cl_now().mono;
    const uint64_t us = until > now ? until - now : 0;
    if (us && poll(&p, 1, (int)((us > 10 * CTL_SEC ? 10 * CTL_SEC : us + CTL_MSEC - 1) / CTL_MSEC)) <= 0) return 0;
    const ssize_t n = recv(cl->sock, buf, CTL_DGRAM_RX_MAX + 1, MSG_DONTWAIT);
    if (n < 0 && errno == ECONNREFUSED) cl->refused++;
    return n > 0 ? (size_t)n : 0;
}

static uint64_t earlier(uint64_t a, uint64_t b) { return a < b ? a : b; }

/* one handshake, until `until`: CL_OK, CL_NO_ANSWER or CL_LOCAL (said) */
static int handshake(client_t *cl, ctl_init_t *i, uint64_t until) {
    uint8_t d[CTL_DGRAM_RX_MAX + 1];
    uint64_t ahead = 0;
    i->remote = cl->p.addr;
    i->local = cl->local;
    i->send = send_cb;
    i->arg = cl;
    while (!i->done) {
        const ctl_now_t now = cl_now();
        if (now.mono >= until) return CL_NO_ANSWER;
        const int rc = ctl_init_tick(i, now, &ahead);
        if (rc == CTL_ERR_LIMIT) {
            cl_say("the last timestamp sent to this server is %llu s ahead of this clock, which was wrong then or is wrong now.  Wait, or use `karidns-ctrl reset-clock --server NAME` when the clock is right",
                   (unsigned long long)(ahead / CTL_SEC));
            return CL_LOCAL;
        }
        if (rc != CTL_OK) {
            cl_say(rc == CTL_ERR_IO ? "the timestamp cannot be stored in seq/: %s" : "the handshake cannot be made: %s", rc == CTL_ERR_IO ? strerror(errno) : "a failure of the crypto library");
            return CL_LOCAL;
        }
        const size_t n = net_recv(cl, earlier(until, ctl_init_deadline(i)), d);
        if (n) (void)ctl_init_datagram(i, cl_now(), &cl->p.addr, d, n);
    }
    cl_close(cl);
    if (ctl_init_session(i, &cl->s, cl_now(), cl->step) != CTL_OK) {
        cl_say("out of memory");
        return CL_LOCAL;
    }
    cl->up = true;
    cl->last = false;
    cl->hello = false;
    return CL_OK;
}

/* with one own key, one key of the server and one locator */
static int try_pair(client_t *cl, int self, const uint8_t *server_pk, const uint8_t *locator, uint64_t until) {
    static ctl_init_t i;
    uint64_t last;
    if (ctl_init_connect(&i, cl->c, &cl->own[self], server_pk, locator) != CTL_OK) {
        ctl_init_free(&i);
        cl_say("the key of the server in its profile cannot be used");
        return CL_LOCAL;
    }
    int rc = cl_lock(cl, cl->own[self].h, i.server.h, &last);
    if (rc == CL_OK) {
        i.last_sent = last;
        i.save_last_sent = save_last_sent;
        rc = handshake(cl, &i, until);
    }
    cl_unlock(cl);                               /* the session exists, or the attempt is over: the next one may try (7.1 step 7) */
    if (rc == CL_OK) {
        ctl_sig_free(&cl->server);
        cl->server = i.server;
        memset(&i.server, 0, sizeof(i.server));
        cl->self = self;
    }
    ctl_init_free(&i);
    return rc;
}

/* 0 or 1; -1: it is not a key of this host */
static int own_by_fpr(const st_key_t *k, const ctl_sigkey_t own[2], const uint8_t fpr[CTL_FPR_LEN]) {
    if (memcmp(own[0].h, fpr, CTL_FPR_LEN) == 0) return 0;
    return k->have_next && memcmp(own[1].h, fpr, CTL_FPR_LEN) == 0 ? 1 : -1;
}

bool cl_way(const profile_t *p, const st_key_t *k, const ctl_sigkey_t own[2], int way, int *self, const uint8_t **pk, const uint8_t **locator) {
    *self = own_by_fpr(k, own, way == CL_WAY_ROTATE ? p->rot_fpr : p->key_fpr);
    *pk = way == CL_WAY_NEXT ? p->next_pk : p->pk;
    *locator = way == CL_WAY_ROTATE ? p->rot_locator : way == CL_WAY_NEXT ? p->next_locator : p->locator;
    return way == CL_WAY_NOW || (way == CL_WAY_ROTATE ? p->have_rotate && *self >= 0 : p->have_next);
}

bool cl_way_worked(profile_t *p, int way) {
    const bool approved = p->approved;
    if (way == CL_WAY_ROTATE) {                  /* the server deletes the old key with the first packet of this session (10.1 step 3) */
        memcpy(p->locator, p->rot_locator, sizeof(p->locator));
        memcpy(p->key_fpr, p->rot_fpr, sizeof(p->key_fpr));
        p->have_rotate = false;
    } else if (way == CL_WAY_NEXT) {             /* the old server key is gone, or goes with the KEY_NEXT_ACK (10.2) */
        memcpy(p->pk, p->next_pk, sizeof(p->pk));
        memcpy(p->locator, p->next_locator, sizeof(p->locator));
        p->have_next = false;
    }
    p->approved = true;                          /* a normal handshake works only for a peer that root has approved (9.2) */
    return way != CL_WAY_NOW || !approved;
}

bool cl_next_known(profile_t *p, const uint8_t pk[CTL_PK_LEN], const uint8_t locator[CTL_LOCATOR_LEN]) {
    const bool known = p->have_next && memcmp(p->next_pk, pk, CTL_PK_LEN) == 0 && memcmp(p->next_locator, locator, CTL_LOCATOR_LEN) == 0;
    p->have_next = true;
    memcpy(p->next_pk, pk, CTL_PK_LEN);
    memcpy(p->next_locator, locator, CTL_LOCATOR_LEN);
    return known;
}

int cl_session(client_t *cl) {
    profile_t *const p = &cl->p;
    const uint8_t *pk, *locator;
    int self, rc = CL_NO_ANSWER;
    unsigned left = 0;
    bool changed = false;
    for (int way = 0; way < CL_WAYS; way++) left += cl_way(p, &cl->key, cl->own, way, &self, &pk, &locator);
    (void)cl_way(p, &cl->key, cl->own, CL_WAY_NOW, &self, &pk, &locator);
    if (self < 0) {
        cl_say("the profile of %s belongs to another key than the one in client.key", p->name);
        return CL_LOCAL;
    }
    for (int way = 0; way < CL_WAYS && rc == CL_NO_ANSWER; way++) {
        if (!cl_way(p, &cl->key, cl->own, way, &self, &pk, &locator)) continue;
        const uint64_t mono = cl_now().mono;
        const uint64_t until = mono < cl->end ? mono + (cl->end - mono) / left-- : mono;       /* silence is all that a wrong pair gets, so each has its part of the time */
        rc = try_pair(cl, self, pk, locator, until);
        if (rc == CL_OK) changed = cl_way_worked(p, way);
    }
    if (rc == CL_NO_ANSWER) cl_no_answer(cl);
    if (rc != CL_OK) return rc;
    return changed ? cl_profile_save(cl) : CL_OK;
}

void cl_no_answer(const client_t *cl) {
    char a[64];
    addr_text(&cl->p.addr, a);
    cl_say("no answer from %s: wrong address or port, firewall, clock off by more than the window (%u s), key unknown or revoked, or the server is down.  The log of the server may say more%s", a,
           (unsigned)(CTL_CLOCK_WINDOW / CTL_SEC),
           cl->too_large ? ".  (The datagrams are too large for the way to it: they need an MTU of 1228, 1248 with IPv6, and are never fragmented)" : cl->refused ? ".  (ICMP errors came: perhaps nothing listens on this port; anybody can send such an error)" : "");
}

static bool pump_end(client_t *cl) {
    ctl_session_free(&cl->s);
    cl->up = false;
    return false;
}

bool cl_pump(client_t *cl, uint64_t until) {
    uint8_t d[CTL_DGRAM_RX_MAX + 1];
    size_t n;
    if (!cl->up) return false;
    if (cl->last) return pump_end(cl);
    uint64_t mono = cl_now().mono;
    ctl_conn_tick(&cl->s.conn, mono);
    for (int k = 0; k < CTL_GOV_BATCH && (n = ctl_session_tx(cl->c, &cl->s, mono, d)) > 0; k++) net_send(cl, d, n);
    until = earlier(until, ctl_conn_deadline(&cl->s.conn, mono));
    if (until <= mono) until = mono + CTL_MSEC;
    n = net_recv(cl, until, d);
    for (int k = 1; n; k++) {
        if (d[0] == CTL_DATA) (void)ctl_session_rx(cl->c, &cl->s, cl_now().mono, &cl->p.addr, d, n);
        n = k < CTL_GOV_BATCH ? net_recv(cl, 0, d) : 0;                 /* (none is taken from the socket that is not looked at) */
    }
    mono = cl_now().mono;
    for (int k = 0; k < CTL_GOV_BATCH && (n = ctl_session_tx(cl->c, &cl->s, mono, d)) > 0; k++) net_send(cl, d, n);
    if (!ctl_session_expired(&cl->s, mono)) return true;
    cl->last = cl->s.conn.closed;                /* an answer may have come just before the CLOSE: the caller looks for it first */
    return cl->last || pump_end(cl);
}

void cl_close(client_t *cl) {
    uint8_t d[CTL_DGRAM_MAX];
    if (!cl->up) return;
    ctl_conn_close(&cl->s.conn, CTL_CLOSE_DONE);
    const size_t n = ctl_session_tx(cl->c, &cl->s, cl_now().mono, d);
    if (n) net_send(cl, d, n);
    ctl_session_free(&cl->s);
    cl->up = false;
}

int cl_request(client_t *cl, uint16_t op, const uint8_t *tlv, size_t len, uint8_t **body, size_t *blen, void (*progress)(client_t *cl)) {
    uint8_t id[CTL_REQID_LEN];
    uint32_t stream;
    const uint64_t mono = cl_now().mono;
    const uint64_t ms = mono < cl->end ? (cl->end - mono) / CTL_MSEC : 0;
    const uint32_t deadline = ms < CTL_DEADLINE_MIN ? CTL_DEADLINE_MIN : ms > CTL_DEADLINE_MAX ? CTL_DEADLINE_MAX : (uint32_t)ms;
    *body = NULL;
    *blen = 0;
    if (!cl->up || ctl_rand(id, sizeof(id)) != CTL_OK || ctl_rpc_send(&cl->s.conn, mono, op, id, deadline, tlv, len, &stream) != CTL_OK) return -1;
    while (cl_now().mono < cl->end) {
        ctl_env_t e;
        const uint8_t *b;
        uint16_t st;
        if (!cl_pump(cl, cl->end)) return -1;
        const int rc = ctl_rpc_recv(&cl->s.conn, stream, &e, &b, &st);
        if (rc == 0) continue;
        if (rc < 0) return st;
        if (e.op != op || memcmp(e.request_id, id, sizeof(id)) != 0) return CTL_ST_BAD_REQUEST;
        if (e.flags & CTL_RPC_MORE) {
            ctl_rpc_recv_done(&cl->s.conn, stream, &e);
            if (progress) progress(cl);
            continue;
        }
        *body = malloc(e.body_len + 1);
        if (*body) {
            memcpy(*body, b, e.body_len);
            *blen = e.body_len;
        }
        ctl_rpc_recv_done(&cl->s.conn, stream, &e);
        return *body ? e.status : CTL_ST_FAILED;
    }
    return -1;
}

/* A new key of the server (10.2).  It has to be stored before it is confirmed.  Whether a profile that went out over a descriptor was stored is known only when it comes back: so
 * such a run confirms only the key that its profile had already.  KEY_NEXT_ACK does not name the key, hence the comparison */
static int next_key(client_t *cl, const uint8_t *tlv, size_t len) {
    profile_t *const p = &cl->p;
    ctl_sigkey_t k;
    uint8_t loc[CTL_LOCATOR_LEN], *b;
    size_t n;
    const int rc = ctl_next_key_check(cl->c, &cl->s, &cl->server, cl->own[cl->self].h, tlv, len, &k, loc);
    if (rc == 0) return CL_OK;
    if (rc < 0) {
        cl_say("WARNING: %s sent a new key that is not signed by the old one; it is ignored", p->name);
        return CL_OK;
    }
    const bool known = cl_next_known(p, k.pk, loc);
    ctl_sig_free(&k);
    if (!known && cl_profile_save(cl) != CL_OK) return CL_LOCAL;
    if (!known && !cl->on_disk) return CL_OK;
    if (cl_request(cl, CTL_OP_KEY_NEXT_ACK, NULL, 0, &b, &n, NULL) != CTL_ST_OK) {
        free(b);
        return CL_OK;                            /* the next run does it */
    }
    free(b);
    (void)cl_way_worked(p, CL_WAY_NEXT);
    return cl_profile_save(cl);
}

int cl_hello(client_t *cl) {
    uint8_t *b;
    size_t n;
    ctl_tlv_t t;
    int rc = CL_OK;
    if (cl_request(cl, CTL_OP_HELLO, NULL, 0, &b, &n, NULL) != CTL_ST_OK || !ctl_tlv_find(b, n, CTL_T_INSTANCE_ID, &t)) {
        free(b);
        cl_say("%s ended the session before it said hello", cl->p.name);
        return CL_NO_ANSWER;
    }
    memcpy(cl->instance, t.val, sizeof(cl->instance));
    cl->hello = true;
    rc = next_key(cl, b, n);
    free(b);
    return rc;
}

/* === commands ================================================================================================================================================================================== */

static void fpr_line(const client_t *cl, FILE *f) {
    char t[CTL_FPR_TEXT];
    ctl_fpr_text(cl->own[0].h, t);
    fprintf(f, "Key fingerprint of this host: %s\n", t);
    fflush(f);
}

int cl_cmd_keygen(const char *state_dir, const char *name, const char *pubkey_out) {
    client_t cl;
    int rc = cl_open(&cl, state_dir, 60);
    if (rc == CL_OK) rc = cl_key_load(&cl, true);
    if (rc == CL_OK && pubkey_out) {
        const int fd = open(pubkey_out, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        const bool ok = fd >= 0 && cl_out(&cl, fd, cl.own[0].pk, CTL_PK_LEN);
        if ((fd >= 0 && close(fd) != 0) || !ok) {
            cl_say("%s cannot be written: %s", pubkey_out, strerror(errno));
            rc = CL_LOCAL;
        }
    }
    if (rc == CL_OK) {
        char h[2 * CTL_FPR_LEN + 1];
        for (int i = 0; i < CTL_FPR_LEN; i++) snprintf(h + 2 * i, 3, "%02x", cl.own[0].h[i]);
        fpr_line(&cl, stdout);
        printf("On the server: karictl remote enroll --name %s --allow read --expect-fingerprint %s\n", name, h);
    }
    cl_free(&cl);
    return rc;
}

/* What ends the program while the terminal does not echo: the echo comes back first */
static const int k_ends[] = { SIGINT, SIGTERM, SIGHUP, SIGQUIT };
#define N_ENDS (sizeof(k_ends) / sizeof(k_ends[0]))
static struct termios g_tty;
static void on_end(int sig) {
    (void)tcsetattr(STDIN_FILENO, TCSANOW, &g_tty);
    signal(sig, SIG_DFL);
    raise(sig);                                  /* it ends the program when this function returns */
}

/* The enrollment code: from the terminal without echo, or a line of standard input; never from the arguments, which other users can see */
static bool code_read(char *out, size_t n) {
    struct termios old, quiet;
    struct sigaction was[N_ENDS], ends;
    const bool tty = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &old) == 0;
    if (tty) {
        memset(&ends, 0, sizeof(ends));
        g_tty = old;
        ends.sa_handler = on_end;
        for (size_t i = 0; i < N_ENDS; i++) {
            (void)sigaction(k_ends[i], &ends, &was[i]);
            if (was[i].sa_handler == SIG_IGN) (void)sigaction(k_ends[i], &was[i], NULL);      /* (nohup) */
        }
        quiet = old;
        quiet.c_lflag &= ~(tcflag_t)ECHO;
        fputs("Enrollment code: ", stderr);
        fflush(stderr);
        (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet);
    }
    size_t o = 0;
    char c;
    ssize_t k;
    while ((k = read(STDIN_FILENO, &c, 1)) == 1 && c != '\n') if (o + 1 < n) out[o++] = c;       /* (without stdio, whose buffer would keep the code) */
    out[o] = '\0';
    if (tty) {
        (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
        fputc('\n', stderr);
        for (size_t i = 0; i < N_ENDS; i++) (void)sigaction(k_ends[i], &was[i], NULL);
    }
    return k >= 0 && o > 0;
}

/* what this host proposes as its name: for the eyes of root on the server only */
static void host_name(char out[CTL_NAME_LEN]) {
    char h[256] = "";
    size_t o = 0;
    (void)gethostname(h, sizeof(h) - 1);
    for (const char *p = h; *p && o < CTL_NAME_LEN - 1; p++) out[o++] = isalnum((unsigned char)*p) || *p == '.' || *p == '_' ? *p : '-';
    out[o] = '\0';
    if (!o) snprintf(out, CTL_NAME_LEN, "client");
}

static void waiting(client_t *cl) {
    char t[CTL_FPR_TEXT];
    ctl_fpr_text(cl->own[0].h, t);
    printf("Waiting for approval on the server.  Fingerprint of this host: %s\n", t);
    fflush(stdout);
}

/* after EN2: the profile is stored, and then the question is put to root (9.2 steps 6 to 9) */
static int enroll_confirm(client_t *cl) {
    uint8_t *b;
    size_t n;
    const int st = cl_request(cl, CTL_OP_ENROLL_CONFIRM, NULL, 0, &b, &n, waiting);
    free(b);
    if (st == CTL_ST_OK) {
        cl->p.approved = true;
        if (cl_profile_save(cl) != CL_OK) return CL_LOCAL;
        cl_close(cl);
        const int rc = cl_session(cl);           /* the first normal one: from now on nobody is asked (9.2) */
        if (rc == CL_OK) printf("Enrolled: %s\n", cl->p.name);
        else cl_say("the enrollment was approved, but the first connection did not work; `karidns-ctrl call --server %s` tries it again", cl->p.name);
        return rc;
    }
    if (st == CTL_ST_DENIED || st == CTL_ST_FAILED) {
        if (cl->on_disk) (void)unlinkat(cl->servers, cl->p.name, 0);
        cl_say("the server did not approve this host, or the enrollment window has closed");
        return CL_NOT_OK;
    }
    cl_say("there was no decision in time.  If this host is approved later, `karidns-ctrl call --server %s` will work; if not, enroll it again", cl->p.name);
    return CL_NO_ANSWER;
}

int cl_cmd_enroll(const char *state_dir, const char *server, const char *name, int out_fd, unsigned timeout_s) {
    static ctl_init_t i;
    client_t cl;
    char code[200], me[CTL_NAME_LEN];
    uint8_t *old;
    size_t n;
    memset(&i, 0, sizeof(i));
    int rc = cl_open(&cl, state_dir, timeout_s);
    cl.on_disk = out_fd < 0;
    cl.out_fd = out_fd;
    if (rc == CL_OK && !addr_parse(server, &cl.p.addr)) {
        cl_say("%s is not an address with a port: 192.0.2.1:954, [2001:db8::1]:954 (names are not looked up; without a port: %d)", server, CTRL_DEFAULT_PORT);
        rc = CL_LOCAL;
    }
    if (rc == CL_OK && (!ctl_name_ok(name) || name[0] == '.')) {
        cl_say("%s is not a name: 1 to 63 characters of A-Z a-z 0-9 . _ -, and no dot at the start", name);
        rc = CL_LOCAL;
    }
    if (rc == CL_OK && cl.on_disk && st_read(cl.servers, name, PROFILE_MAX, &old, &n) == CTL_OK) {
        profile_t p;
        char err[200];
        if (!profile_get(&p, (const char *)old, n, err, sizeof(err)) || p.approved) {
            cl_say("there is a server %s already; remove servers/%s from the state directory if it is to be enrolled again", name, name);
            rc = CL_LOCAL;
        }
        st_free(old, n);
    }
    if (rc == CL_OK) rc = cl_key_load(&cl, true);
    if (rc == CL_OK) {
        fpr_line(&cl, stdout);
        host_name(me);
        if (!code_read(code, sizeof(code)) || ctl_init_enroll(&i, cl.c, &cl.own[0], code, me) != CTL_OK) {
            cl_say("this is not an enrollment code of `karictl remote enroll`: 64 characters in 8 groups; its last characters find typing errors");
            rc = CL_LOCAL;
        }
        OPENSSL_cleanse(code, sizeof(code));
    }
    snprintf(cl.p.name, sizeof(cl.p.name), "%s", name);
    if (rc == CL_OK) rc = cl_connect(&cl);
    if (rc == CL_OK) rc = cl_sandbox(&cl);
    if (rc == CL_OK) {
        rc = handshake(&cl, &i, cl.end);
        if (rc == CL_NO_ANSWER) cl_no_answer(&cl);
    }
    if (rc == CL_OK) {
        memcpy(cl.p.pk, i.server.pk, CTL_PK_LEN);
        memcpy(cl.p.locator, i.new_locator, CTL_LOCATOR_LEN);
        memcpy(cl.p.key_fpr, cl.own[0].h, CTL_FPR_LEN);
        rc = cl_profile_save(&cl);               /* before the question: an approval that is given while this process dies is not lost */
    }
    ctl_init_free(&i);
    if (rc == CL_OK) rc = enroll_confirm(&cl);
    cl_free(&cl);
    return rc;
}

/* The other servers whose profile still belongs to the own key `fpr`; list: their names */
static unsigned servers_with(client_t *cl, const uint8_t fpr[CTL_FPR_LEN], const char *but, char *list, size_t len) {
    char *names;
    unsigned n = 0;
    size_t o = 0;
    list[0] = '\0';
    names = st_list(cl->servers);
    for (char *p = names; p && *p; p += strlen(p) + 1) {
        uint8_t *b;
        size_t k;
        profile_t q;
        char err[200];
        if (strcmp(p, but) == 0 || st_read(cl->servers, p, PROFILE_MAX, &b, &k) != CTL_OK) continue;
        const bool ok = profile_get(&q, (const char *)b, k, err, sizeof(err));
        st_free(b, k);
        if (!ok || memcmp(q.key_fpr, fpr, CTL_FPR_LEN) != 0) continue;
        n++;
        if (o + strlen(p) + 3 < len) o += (size_t)snprintf(list + o, len - o, "%s%s", o ? ", " : "", p);
    }
    free(names);
    return n;
}

/* client.key again, as it is now, with the lock */
static bool key_again(client_t *cl) {
    ctl_sig_free(&cl->own[0]);
    ctl_sig_free(&cl->own[1]);
    if (key_read(cl->c, cl->dir, &cl->key) == CTL_OK && keys_make(cl->c, &cl->key, cl->own) == CTL_OK) return true;
    cl_say("client.key cannot be used: it is damaged or cannot be read");
    return false;
}

/* The next key, stored before a server hears of it.  Another `rotate`, for another server, can have made one since client.key was read: it is one for all servers, so that one is used */
static int key_next(client_t *cl) {
    int rc = CL_LOCAL;
    if (!key_lock(cl)) return CL_LOCAL;
    if (key_again(cl)) {
        rc = CL_OK;
        if (!cl->key.have_next) {
            cl->key.have_next = ctl_rand(cl->key.next, CTL_SIGSEED_LEN) == CTL_OK;
            rc = cl->key.have_next && ctl_sig_from_seed(cl->c, cl->key.next, &cl->own[1]) == CTL_OK ? cl_key_save(cl) : CL_LOCAL;
        }
    }
    (void)flock(cl->dir, LOCK_UN);
    return rc;
}

/* the old key is in no profile any more: the next one takes its place */
static int key_promote_locked(client_t *cl) {
    char list[400];
    const unsigned n = servers_with(cl, cl->own[0].h, cl->p.name, list, sizeof(list));
    if (n) {
        printf("The old key stays for: %s.  Rotate it there too\n", list);
        return CL_OK;
    }
    memcpy(cl->key.seed, cl->key.next, CTL_SIGSEED_LEN);
    OPENSSL_cleanse(cl->key.next, CTL_SIGSEED_LEN);
    cl->key.have_next = false;
    return cl_key_save(cl);
}
static int key_promote(client_t *cl) {
    uint8_t old[CTL_HASH_LEN];
    int rc = CL_LOCAL;
    memcpy(old, cl->own[0].h, sizeof(old));
    if (!key_lock(cl)) return CL_LOCAL;
    if (key_again(cl)) rc = cl->key.have_next && memcmp(cl->own[0].h, old, sizeof(old)) == 0 ? key_promote_locked(cl) : CL_OK;       /* (else another run has done it) */
    (void)flock(cl->dir, LOCK_UN);
    return rc;
}

/* The rotation of the own key at one server (10.1).  The key is one for all servers, so the old one goes when the last profile has left it */
int cl_cmd_rotate(const char *state_dir, const char *name, unsigned timeout_s) {
    static uint8_t tlv[CTL_ROTATE_TLVS];
    client_t cl;
    char list[400];
    int rc = cl_open(&cl, state_dir, timeout_s);
    if (rc == CL_OK) rc = cl_key_load(&cl, false);
    if (rc == CL_OK) rc = cl_profile_disk(&cl, name);
    if (rc == CL_OK && own_by_fpr(&cl.key, cl.own, cl.p.key_fpr) == 1) {             /* this server has the next key already */
        if (servers_with(&cl, cl.own[0].h, name, list, sizeof(list))) {
            cl_say("%s has the new key already.  Rotate it at these servers first, then there can be another one: %s", name, list);
            rc = CL_LOCAL;
        } else {                                 /* a run that was cut off before the old key was removed */
            rc = key_promote(&cl);
            if (rc == CL_OK) printf("Rotated: %s\n", name);
        }
        cl_free(&cl);
        return rc;
    }
    if (rc == CL_OK && !cl.key.have_next) rc = key_next(&cl);
    if (rc == CL_OK) rc = cl_connect(&cl);
    if (rc == CL_OK) rc = cl_sandbox(&cl);
    if (rc == CL_OK) rc = cl_session(&cl);
    if (rc == CL_OK) rc = cl_hello(&cl);
    if (rc == CL_OK && cl.self == 0) {
        uint8_t *b = NULL;
        size_t n = 0;
        ctl_tlv_t t;
        const int st = ctl_rotate_request(cl.c, &cl.s, &cl.own[0], &cl.own[1], cl.server.h, tlv) == CTL_OK ? cl_request(&cl, CTL_OP_KEY_ROTATE, tlv, sizeof(tlv), &b, &n, NULL) : -1;
        if (st == CTL_ST_OK && ctl_tlv_find(b, n, CTL_T_NEW_LOCATOR, &t)) {
            cl.p.have_rotate = true;
            memcpy(cl.p.rot_locator, t.val, CTL_LOCATOR_LEN);
            memcpy(cl.p.rot_fpr, cl.own[1].h, CTL_FPR_LEN);
            rc = cl_profile_save(&cl);
            cl_close(&cl);
            if (rc == CL_OK) rc = cl_session(&cl);                       /* the first session with the new key makes it the only one */
            if (rc == CL_OK) rc = cl_hello(&cl);
        } else {
            cl_say(st == CTL_ST_BUSY ? "%s is busy: its own key is being rotated, or this host has asked too often.  Try again later" : "%s did not take the new key; the old one stays in use", name);
            rc = st < 0 ? CL_NO_ANSWER : CL_NOT_OK;
        }
        free(b);
    }
    if (rc == CL_OK && cl.self != 1) {
        cl_say("the new key did not get an answer; the old one still works.  Try again later");
        rc = CL_NOT_OK;
    }
    if (rc == CL_OK) rc = key_promote(&cl);
    if (rc == CL_OK) printf("Rotated: %s\n", name);
    cl_free(&cl);
    return rc;
}

int cl_cmd_reset_clock(const char *state_dir, const char *name, int profile_fd) {
    client_t cl;
    uint64_t last;
    int rc = cl_open(&cl, state_dir, 15);
    if (rc == CL_OK) rc = cl_key_load(&cl, false);
    if (rc == CL_OK) rc = name ? cl_profile_disk(&cl, name) : cl_profile_fd(&cl, profile_fd);
    for (int k = 0; rc == CL_OK && k < (cl.key.have_next ? 2 : 1); k++) {
        uint8_t h[CTL_HASH_LEN];
        for (int n = 0; rc == CL_OK && n < (cl.p.have_next ? 2 : 1); n++) {
            rc = ctl_hash1(cl.c, n ? cl.p.next_pk : cl.p.pk, CTL_PK_LEN, h) == CTL_OK ? cl_lock(&cl, cl.own[k].h, h, &last) : CL_LOCAL;
            if (rc == CL_OK && (ftruncate(cl.lock, 0) != 0 || fsync(cl.lock) != 0)) {
                cl_say("the file in seq/ cannot be emptied: %s", strerror(errno));
                rc = CL_LOCAL;
            }
            cl_unlock(&cl);
        }
    }
    if (rc == CL_OK) printf("The last timestamp sent to %s is forgotten.  If the clock of the server was ahead as well and it stays silent: `karictl remote peers` there says until when\n", cl.p.name);
    cl_free(&cl);
    return rc;
}
