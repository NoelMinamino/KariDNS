/*
 * ctrl_state.c - state files of karidns-ctrl (docs/kdctl1-spec.md 14.5).  See ctrl_state.h.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "ctrl_state.h"
#include "dns_portable.h"

/* === files ================================================================================================================================================ */

int st_dir_open(int at, const char *path, bool make, char *err, size_t errlen) {
    struct stat st;
    if (make && mkdirat(at, path, 0700) != 0 && errno != EEXIST) {
        snprintf(err, errlen, "cannot create %s: %s", path, strerror(errno));
        return -1;
    }
    const int fd = openat(at, path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 || fstat(fd, &st) != 0) {
        snprintf(err, errlen, "cannot open the state directory %s: %s", path, strerror(errno));
        if (fd >= 0) close(fd);
        return -1;
    }
    if (st.st_uid == geteuid() && (st.st_mode & 07777) == 0700) return fd;
    snprintf(err, errlen, "the state directory %s must be owned by the user of this program (uid %u; it is %u) and have mode 0700 (it is %04o)", path, (unsigned)geteuid(), (unsigned)st.st_uid,
             (unsigned)(st.st_mode & 07777));
    close(fd);
    return -1;
}

/* false: errno; the time is up */
static bool wait_for_reader(int fd, uint64_t until) {
    struct pollfd p = { .fd = fd, .events = POLLOUT };
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    const uint64_t now = (uint64_t)t.tv_sec * CTL_SEC + (uint64_t)t.tv_nsec / 1000, us = until > now ? until - now : 0;
    if (us) return poll(&p, 1, (int)((us > 10 * CTL_SEC ? 10 * CTL_SEC : us + CTL_MSEC - 1) / CTL_MSEC)) >= 0 || errno == EINTR;       /* (the next write() says how it is) */
    errno = ETIMEDOUT;
    return false;
}

bool st_write_all(int fd, const void *v, size_t n, uint64_t until) {
    const uint8_t *p = v;
    while (n > 0) {
        const ssize_t k = write(fd, p, n);
        if (k < 0 && (errno == EINTR || (errno == EAGAIN && wait_for_reader(fd, until)))) continue;
        if (k <= 0) return false;
        p += k;
        n -= (size_t)k;
    }
    return true;
}

int st_write(int dir, const char *name, const void *p, size_t n) {
    char tmp[80];
    if (snprintf(tmp, sizeof(tmp), ".%s.tmp", name) >= (int)sizeof(tmp)) return CTL_ERR_IO;       /* (no name of a server begins with a dot) */
    (void)unlinkat(dir, tmp, 0);                                         /* of a run that was cut off */
    const int fd = openat(dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return CTL_ERR_IO;
    bool ok = st_write_all(fd, p, n, 0) && fsync(fd) == 0;
    ok = close(fd) == 0 && ok;
    if (!ok || renameat(dir, tmp, dir, name) != 0) {
        (void)unlinkat(dir, tmp, 0);
        return CTL_ERR_IO;
    }
    return fsync(dir) == 0 ? CTL_OK : CTRL_ERR_TORN;
}

/* n octets, or what there is of them; -1: errno */
static ssize_t read_all(int fd, uint8_t *p, size_t n) {
    size_t have = 0;
    while (have < n) {
        const ssize_t k = read(fd, p + have, n - have);
        if (k < 0 && errno == EINTR) continue;
        if (k < 0) return -1;
        if (k == 0) break;
        have += (size_t)k;
    }
    return (ssize_t)have;
}

int st_read(int dir, const char *name, size_t max, uint8_t **out, size_t *len) {
    struct stat st;
    *out = NULL;
    const int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? CTL_ERR_NOT_FOUND : CTL_ERR_IO;
    int rc = fstat(fd, &st) == 0 ? CTL_OK : CTL_ERR_IO;
    if (rc == CTL_OK && !S_ISREG(st.st_mode)) {
        errno = EINVAL;
        rc = CTL_ERR_IO;
    }
    if (rc == CTL_OK && (uint64_t)st.st_size > max) rc = CTL_ERR_LIMIT;
    uint8_t *b = rc == CTL_OK ? malloc((size_t)st.st_size + 1) : NULL;
    ssize_t n = b ? read_all(fd, b, (size_t)st.st_size) : -1;
    const int e = errno;
    close(fd);
    errno = e;
    if (rc == CTL_OK && n < 0) rc = CTL_ERR_IO;
    if (rc != CTL_OK) {
        free(b);
        return rc;
    }
    *out = b;
    *len = (size_t)n;
    return CTL_OK;
}

void st_free(uint8_t *p, size_t len) {
    if (p) OPENSSL_cleanse(p, len);
    free(p);
}

char *st_list(int dir) {
    const int fd = openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR *const d = fd >= 0 ? fdopendir(fd) : NULL;
    char *all = d ? calloc(1, 1) : NULL;
    size_t len = 0;
    for (const struct dirent *e; all && (e = readdir(d));) {
        const size_t n = strlen(e->d_name);
        if (e->d_name[0] == '.') continue;
        char *const p = realloc(all, len + n + 2);
        if (!p) {
            free(all);
            all = NULL;
            break;
        }
        all = p;
        memcpy(all + len, e->d_name, n + 1);
        len += n + 1;
        all[len] = '\0';
    }
    if (d) closedir(d);
    else if (fd >= 0) close(fd);
    return all;
}

/* === key files ============================================================================================================================================= */

int st_key_put(ctl_crypto_t *c, uint8_t out[ST_KEY_LEN], const char *magic, const uint8_t *seed, const uint8_t *next) {
    memset(out, 0, ST_KEY_LEN);
    memcpy(out, magic, 4);
    out[4] = 1;
    out[5] = next ? 1 : 0;
    memcpy(out + 8, seed, CTL_SIGSEED_LEN);
    if (next) memcpy(out + 40, next, CTL_SIGSEED_LEN);
    return ctl_hash1(c, out, 72, out + 72);
}

int st_key_get(ctl_crypto_t *c, const uint8_t *in, size_t len, const char *magic, st_key_t *k) {
    uint8_t h[CTL_HASH_LEN];
    memset(k, 0, sizeof(*k));
    if (len != ST_KEY_LEN || memcmp(in, magic, 4) != 0 || in[4] != 1 || in[5] > 1 || !ctl_is_zero(in + 6, 2)) return CTL_ERR;
    if (ctl_hash1(c, in, 72, h) != CTL_OK || CRYPTO_memcmp(h, in + 72, CTL_HASH_LEN) != 0) return CTL_ERR;
    if (!in[5] && !ctl_is_zero(in + 40, CTL_SIGSEED_LEN)) return CTL_ERR;
    memcpy(k->seed, in + 8, CTL_SIGSEED_LEN);
    memcpy(k->next, in + 40, CTL_SIGSEED_LEN);
    k->have_next = in[5];
    return CTL_OK;
}

int st_version(const uint8_t *in, size_t len, const char *magic) { return len > 4 && memcmp(in, magic, 4) == 0 ? in[4] : -1; }

/* === peers ==================================================================================================================================================== */

#define PEERS_HDR 16
#define KEY_LEN (10 + CTL_PK_LEN)                /* place, state, since (8), public key */
#define LOC_LEN 18                               /* key, server, locator (16) */
#define PEER_MAX 6000                            /* the TLVs of one peer: a name, two numbers, two keys, two locators */
enum { T_PEER = 1, T_NAME, T_RIGHTS, T_ACKED, T_KEY, T_LOC, T_REVOKED };
static const uint8_t PEERS_MAGIC[8] = { 'K', 'C', 'P', 'R', 1, 0, 0, 0 };

static int put_peer(const ctl_resp_t *r, unsigned i, uint8_t *b, size_t *o) {
    const ctl_peer_t *p = &r->peer[i];
    uint8_t v[KEY_LEN + 1];
    const uint8_t acked = p->next_acked;
    int rc = ctl_tlv_put(b, PEER_MAX, o, T_NAME, p->name, strlen(p->name));
    if (rc == CTL_OK) rc = ctl_tlv_put_u32(b, PEER_MAX, o, T_RIGHTS, p->rights);
    if (rc == CTL_OK) rc = ctl_tlv_put(b, PEER_MAX, o, T_ACKED, &acked, 1);
    for (uint8_t k = 0; rc == CTL_OK && k < 2; k++) {
        if (!p->state[k]) continue;
        v[0] = k;
        v[1] = p->state[k];
        ctl_put64(v + 2, p->since[k]);
        memcpy(v + 10, p->key[k].pk, CTL_PK_LEN);
        rc = ctl_tlv_put(b, PEER_MAX, o, T_KEY, v, KEY_LEN);
    }
    for (int k = 0; rc == CTL_OK && k < CTL_LOCATORS; k++) {
        const ctl_loc_t *l = &r->loc[k];
        if (!l->used || l->peer != i) continue;
        v[0] = l->key;
        v[1] = l->server;
        memcpy(v + 2, l->locator, CTL_LOCATOR_LEN);
        rc = ctl_tlv_put(b, PEER_MAX, o, T_LOC, v, LOC_LEN);
    }
    return rc;
}

int st_peers_put(ctl_crypto_t *c, const ctl_resp_t *r, uint8_t **out, size_t *len) {
    uint8_t one[PEER_MAX];
    uint8_t *const b = malloc(ST_PEERS_MAX);
    size_t o = PEERS_HDR;
    int rc = b ? CTL_OK : CTL_ERR;
    for (unsigned i = 0; rc == CTL_OK && i < CTL_PEERS; i++) {
        size_t n = 0;
        if (!r->peer[i].used) continue;
        rc = put_peer(r, i, one, &n);
        if (rc == CTL_OK) rc = ctl_tlv_put(b, ST_PEERS_MAX - CTL_HASH_LEN, &o, T_PEER, one, n);
    }
    if (rc == CTL_OK && r->nrevoked) rc = ctl_tlv_put(b, ST_PEERS_MAX - CTL_HASH_LEN, &o, T_REVOKED, r->revoked, r->nrevoked * (size_t)CTL_HASH_LEN);
    if (rc == CTL_OK) {
        memcpy(b, PEERS_MAGIC, 8);
        ctl_put64(b + 8, o - PEERS_HDR);
        rc = ctl_hash1(c, b, o, b + o);
    }
    if (rc != CTL_OK) {
        free(b);
        return rc;
    }
    *out = b;
    *len = o + CTL_HASH_LEN;
    return CTL_OK;
}

/* one KEY or LOC of a peer; false: it is not valid */
static bool get_key(const ctl_tlv_t *t, ctl_peer_load_t *p) {
    if (t->len != KEY_LEN || t->val[0] > 1 || p->key[t->val[0]].state || (t->val[1] != CTL_KEY_ACTIVE && t->val[1] != CTL_KEY_PENDING)) return false;
    p->key[t->val[0]].state = t->val[1];
    p->key[t->val[0]].since = ctl_get64(t->val + 2);
    p->key[t->val[0]].pk = t->val + 10;
    return true;
}

static bool get_loc(const ctl_tlv_t *t, ctl_peer_load_t *p) {
    const int i = p->loc[0].used ? 1 : 0;
    const uint8_t *const v = t->val;
    if (p->loc[i].used || t->len != LOC_LEN) return false;
    p->loc[i].used = true;
    p->loc[i].key = v[0];
    p->loc[i].server = v[1];
    p->loc[i].locator = v + 2;
    return true;
}

static bool get_peer(const ctl_tlv_t *in, ctl_peer_load_t *p, char name[CTL_NAME_LEN]) {
    size_t off = 0;
    unsigned seen = 0;
    ctl_tlv_t t;
    int rc;
    memset(p, 0, sizeof(*p));
    memset(name, 0, CTL_NAME_LEN);
    while ((rc = ctl_tlv_next(in->val, in->len, &off, &t)) == 1) {
        bool ok = false;
        if (t.tag <= T_ACKED && seen & (1u << t.tag)) return false;      /* once */
        if (t.tag <= T_ACKED) seen |= 1u << t.tag;
        if (t.tag == T_NAME && t.len > 0 && t.len < CTL_NAME_LEN) {
            memcpy(name, t.val, t.len);
            ok = ctl_name_ok(name) && strlen(name) == t.len;
        } else if (t.tag == T_RIGHTS && t.len == 4) {
            p->rights = ctl_get32(t.val);
            ok = !(p->rights & ~(uint32_t)CTL_R_ALL);
        } else if (t.tag == T_ACKED && t.len == 1) {
            p->next_acked = t.val[0];
            ok = t.val[0] <= 1;
        } else if (t.tag == T_KEY) {
            ok = get_key(&t, p);
        } else if (t.tag == T_LOC) {
            ok = get_loc(&t, p);
        }
        if (!ok) return false;
    }
    p->name = name;
    return rc == 0 && seen == ((1u << T_NAME) | (1u << T_RIGHTS) | (1u << T_ACKED));
}

/* every TLV of the file; r NULL: it is only looked at */
static int walk(const uint8_t *b, size_t len, ctl_resp_t *r, ctl_now_t now) {
    size_t off = 0;
    bool revoked = false;
    ctl_tlv_t t;
    int rc;
    while ((rc = ctl_tlv_next(b, len, &off, &t)) == 1) {
        if (t.tag == T_PEER) {
            ctl_peer_load_t p;
            char name[CTL_NAME_LEN];
            if (revoked || !get_peer(&t, &p, name) || (r && ctl_resp_load_peer(r, &p, now) < 0)) return CTL_ERR;
        } else if (t.tag == T_REVOKED && !revoked) {
            revoked = true;
            if (t.len == 0 || t.len % CTL_HASH_LEN || t.len / CTL_HASH_LEN > CTL_REVOKED_MAX) return CTL_ERR;
            for (size_t i = 0; r && i < t.len; i += CTL_HASH_LEN) if (ctl_resp_load_revoked(r, t.val + i) != CTL_OK) return CTL_ERR;
        } else {
            return CTL_ERR;
        }
    }
    return rc;
}

int st_peers_load(ctl_crypto_t *c, const uint8_t *in, size_t len, ctl_resp_t *r, ctl_now_t now) {
    uint8_t h[CTL_HASH_LEN];
    if (len < PEERS_HDR + CTL_HASH_LEN || memcmp(in, PEERS_MAGIC, 8) != 0 || ctl_get64(in + 8) != len - PEERS_HDR - CTL_HASH_LEN) return CTL_ERR;
    if (ctl_hash1(c, in, len - CTL_HASH_LEN, h) != CTL_OK || memcmp(h, in + len - CTL_HASH_LEN, CTL_HASH_LEN) != 0) return CTL_ERR;
    const uint8_t *const b = in + PEERS_HDR;
    const size_t n = len - PEERS_HDR - CTL_HASH_LEN;
    return walk(b, n, NULL, now) == CTL_OK && walk(b, n, r, now) == CTL_OK ? CTL_OK : CTL_ERR;
}

/* === replay ===================================================================================================================================================== */

int st_replay_open(int dir, uint8_t *buf, size_t *have) {
    static const uint8_t zero[4096];
    struct stat st;
    const int fd = openat(dir, "replay", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    memset(buf, 0, CTL_REPLAY_FILE);
    ssize_t n = -1;
    if (fstat(fd, &st) == 0) {
        errno = EINVAL;
        if (S_ISREG(st.st_mode)) n = read_all(fd, buf, CTL_REPLAY_FILE);
    }
    bool ok = n >= 0 && (st.st_size <= CTL_REPLAY_FILE || ftruncate(fd, CTL_REPLAY_FILE) == 0);
    for (size_t at = ok ? (size_t)n : 0; ok && at < CTL_REPLAY_FILE;) {  /* written and not only made longer: a full disk is noticed now and not at the first handshake */
        const size_t k = CTL_REPLAY_FILE - at < sizeof(zero) ? CTL_REPLAY_FILE - at : sizeof(zero);
        const ssize_t w = pwrite(fd, zero, k, (off_t)at);
        ok = w > 0;
        if (ok) at += (size_t)w;
    }
    if (ok && st.st_size != CTL_REPLAY_FILE) ok = fsync(fd) == 0 && fsync(dir) == 0;
    if (ok) {
        *have = (size_t)n;
        return fd;
    }
    const int e = errno;
    close(fd);
    errno = e;
    return -1;
}

int st_replay_write(int fd, size_t off, const uint8_t rec[CTL_REPLAY_REC]) {
    return pwrite(fd, rec, CTL_REPLAY_REC, (off_t)off) == CTL_REPLAY_REC && kari_fdatasync(fd) == 0 ? CTL_OK : CTL_ERR_IO;
}
