/*
 * test_ctrl_state.c - the state files of karidns-ctrl (src/ctrld/ctrl_state.c), against docs/kdctl1-spec.md 14.5: what is written can be read again, nothing
 * damaged is accepted, and a write that fails at any step leaves the old file.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ctl_fake_pq.h"
#include "ctl_test.h"
#include "../src/lib/dns_portable.h"

/* the n-th call of one of these from now fails (0: none); a write may also be cut short */
static struct { int write, fsync, rename, pwrite, fdatasync, ftruncate, close; bool cut; unsigned fsyncs; } F;
static bool due(int *n) { return *n > 0 && --*n == 0; }
static ssize_t f_write(int fd, const void *p, size_t n) {
    if (due(&F.write)) { errno = ENOSPC; return -1; }
    return write(fd, p, F.cut && n > 100 ? 100 : n);
}
static ssize_t f_pwrite(int fd, const void *p, size_t n, off_t at) {
    if (due(&F.pwrite)) { errno = ENOSPC; return -1; }
    return pwrite(fd, p, F.cut && n > 1000 ? 1000 : n, at);
}
static int f_fsync(int fd) { F.fsyncs++; if (due(&F.fsync)) { errno = EIO; return -1; } return fsync(fd); }
static int f_fdatasync(int fd) { if (due(&F.fdatasync)) { errno = EIO; return -1; } return kari_fdatasync(fd); }
static int f_ftruncate(int fd, off_t n) { if (due(&F.ftruncate)) { errno = EIO; return -1; } return ftruncate(fd, n); }
static int f_renameat(int a, const char *x, int b, const char *y) { if (due(&F.rename)) { errno = EIO; return -1; } return renameat(a, x, b, y); }
static int f_close(int fd) { const int r = close(fd); if (due(&F.close)) { errno = EIO; return -1; } return r; }
#define write f_write
#define pwrite f_pwrite
#define fsync f_fsync
#define kari_fdatasync f_fdatasync
#define ftruncate f_ftruncate
#define renameat f_renameat
#define close f_close
#include "../src/ctrld/ctrl_state.c"
#undef write
#undef pwrite
#undef fsync
#undef kari_fdatasync
#undef ftruncate
#undef renameat
#undef close

static ctl_crypto_t *C;
static char g_top[] = "/tmp/ctrl_state.XXXXXX";
static int g_dir;
static const ctl_now_t NOW = { 1000 * CTL_SEC, 1800000000ULL * CTL_SEC };

static unsigned files(void) {
    const int fd = openat(g_dir, ".", O_RDONLY | O_DIRECTORY);
    DIR *d = fdopendir(fd);
    unsigned n = 0;
    CHECK(d);
    while (readdir(d)) n++;
    closedir(d);
    return n - 2;
}

static void directory(void) {
    char p[200], err[400];
    CHECK(mkdtemp(g_top));
    snprintf(p, sizeof(p), "%s/state", g_top);
    CHECK(st_dir_open(AT_FDCWD, p, false, err, sizeof(err)) == -1 && strstr(err, "No such file"));
    g_dir = st_dir_open(AT_FDCWD, p, true, err, sizeof(err));
    CHECK(g_dir >= 0);
    int fd = st_dir_open(AT_FDCWD, p, true, err, sizeof(err));           /* it is there */
    CHECK(fd >= 0 && close(fd) == 0);
    for (int m = 0; m < 3; m++) {
        static const mode_t MODE[] = { 0750, 0701, 01700 };
        CHECK(chmod(p, MODE[m]) == 0 && st_dir_open(AT_FDCWD, p, false, err, sizeof(err)) == -1 && strstr(err, "mode 0700"));
    }
    CHECK(chmod(p, 0700) == 0);
    char l[220];
    snprintf(l, sizeof(l), "%s/link", g_top);
    CHECK(symlink(p, l) == 0 && st_dir_open(AT_FDCWD, l, false, err, sizeof(err)) == -1);
    if (geteuid() == 0) {
        CHECK(chown(p, 4242, 0) == 0 && st_dir_open(AT_FDCWD, p, false, err, sizeof(err)) == -1 && strstr(err, "it is 4242") && chown(p, 0, 0) == 0);
    }
    CHECK(unlink(l) == 0);
}

static void expect(const char *name, const char *text) {
    uint8_t *b;
    size_t n;
    CHECK(st_read(g_dir, name, 1000, &b, &n) == CTL_OK && n == strlen(text) && memcmp(b, text, n) == 0);
    st_free(b, n);
}

static void durable_write(void) {
    uint8_t *b;
    size_t n;
    memset(&F, 0, sizeof(F));
    CHECK(st_read(g_dir, "f", 1000, &b, &n) == CTL_ERR_NOT_FOUND && b == NULL);
    CHECK(st_write(g_dir, "f", "old", 3) == CTL_OK && F.fsyncs == 2);    /* the file and the directory */
    struct stat st;
    CHECK(fstatat(g_dir, "f", &st, 0) == 0 && (st.st_mode & 07777) == 0600);
    expect("f", "old");
    /* every step before the rename: the old file is as it was, and nothing is left behind */
    int *const step[] = { &F.write, &F.fsync, &F.close, &F.rename };
    for (size_t i = 0; i < 4; i++) {
        *step[i] = 1;
        CHECK(st_write(g_dir, "f", "new", 3) == CTL_ERR_IO && *step[i] == 0);
        expect("f", "old");
        CHECK(files() == 1);
    }
    /* after it: the new one is there, and the caller is told that it is not sure to stay */
    F.fsync = 2;
    CHECK(st_write(g_dir, "f", "torn", 4) == CTRL_ERR_TORN);
    expect("f", "torn");
    /* two names that differ in the end that the temporary file once had */
    CHECK(st_write(g_dir, "f.tmp", "other", 5) == CTL_OK && st_write(g_dir, "f", "torn", 4) == CTL_OK && files() == 2);
    expect("f.tmp", "other");
    CHECK(unlinkat(g_dir, "f.tmp", 0) == 0);
    /* what a run that was cut off left is replaced, whatever it is; a link is not followed */
    CHECK(symlinkat("f", g_dir, ".f.tmp") == 0);
    CHECK(st_write(g_dir, "f", "again", 5) == CTL_OK && files() == 1);
    expect("f", "again");
    F.cut = true;
    char big[901];
    memset(big, 'x', 900);
    big[900] = 0;
    CHECK(st_write(g_dir, "f", big, 900) == CTL_OK);
    F.cut = false;
    expect("f", big);
    CHECK(st_read(g_dir, "f", 899, &b, &n) == CTL_ERR_LIMIT && b == NULL);
    char name[100];
    memset(name, 'n', 99);
    name[99] = 0;
    CHECK(st_write(g_dir, name, "x", 1) == CTL_ERR_IO);
    CHECK(mkdirat(g_dir, "sub", 0700) == 0 && st_read(g_dir, "sub", 100, &b, &n) == CTL_ERR_IO && unlinkat(g_dir, "sub", AT_REMOVEDIR) == 0);
    CHECK(symlinkat("f", g_dir, "l") == 0 && st_read(g_dir, "l", 1000, &b, &n) == CTL_ERR_IO && unlinkat(g_dir, "l", 0) == 0);
    CHECK(mkfifoat(g_dir, "p", 0600) == 0 && st_read(g_dir, "p", 1000, &b, &n) == CTL_ERR_IO && unlinkat(g_dir, "p", 0) == 0);     /* and does not wait */
    CHECK(unlinkat(g_dir, "f", 0) == 0);
    st_free(NULL, 0);
}

static void key_files(void) {
    uint8_t seed[32], next[32], f[ST_KEY_LEN], g[ST_KEY_LEN + 1];
    st_key_t k;
    t_fill(seed, 32);
    t_fill(next, 32);
    CHECK(st_key_put(C, f, ST_SERVER_KEY, seed, NULL) == CTL_OK && st_key_get(C, f, ST_KEY_LEN, ST_SERVER_KEY, &k) == CTL_OK && !k.have_next && memcmp(k.seed, seed, 32) == 0);
    CHECK(st_key_get(C, f, ST_KEY_LEN, ST_CLIENT_KEY, &k) == CTL_ERR);   /* a server's key is not a client's */
    f[40] = 1;                                                           /* a next key that is not announced, with a sum that is right */
    CHECK(ctl_hash1(C, f, 72, f + 72) == CTL_OK && st_key_get(C, f, ST_KEY_LEN, ST_SERVER_KEY, &k) == CTL_ERR);
    CHECK(st_key_put(C, f, ST_CLIENT_KEY, seed, next) == CTL_OK && st_key_get(C, f, ST_KEY_LEN, ST_CLIENT_KEY, &k) == CTL_OK && k.have_next && memcmp(k.next, next, 32) == 0);
    memcpy(g, f, ST_KEY_LEN);
    g[ST_KEY_LEN] = 0;
    for (size_t n = 0; n <= ST_KEY_LEN + 1; n++) CHECK((st_key_get(C, g, n, ST_CLIENT_KEY, &k) == CTL_OK) == (n == ST_KEY_LEN));
    for (size_t i = 0; i < ST_KEY_LEN; i++) {
        g[i] ^= 0x10;
        CHECK(st_key_get(C, g, ST_KEY_LEN, ST_CLIENT_KEY, &k) == CTL_ERR);
        if (i >= 4 && i < 8) {                                           /* version, flags and reserved octets under a sum that is right */
            CHECK(ctl_hash1(C, g, 72, g + 72) == CTL_OK && st_key_get(C, g, ST_KEY_LEN, ST_CLIENT_KEY, &k) == CTL_ERR);
            memcpy(g + 72, f + 72, 48);
        }
        g[i] ^= 0x10;
    }
}

static void versions(void) {
    const uint8_t f[5] = { 'K', 'C', 'P', 'R', 7 };
    CHECK(st_version(f, 5, ST_PEERS) == 7 && st_version(f, 4, ST_PEERS) == -1 && st_version(f, 5, ST_SERVER_KEY) == -1);
}

/* === peers === */

static int no_save(void *arg) { (void)arg; return CTL_OK; }
static int no_server(void *arg, const uint8_t *a, const uint8_t *b) { (void)arg; (void)a; (void)b; return CTL_OK; }
static int no_replay(void *arg, size_t off, const uint8_t rec[CTL_REPLAY_REC]) { (void)arg; (void)off; (void)rec; return CTL_OK; }
static uint8_t g_seed[2][32];
static unsigned g_warnings;
static void on_log(void *arg, int level, const char *text) { (void)arg; g_warnings += level == CTL_LOG_WARNING && strstr(text, "revoked keys is full"); }

static ctl_resp_t *responder(bool next) {
    static const ctl_resp_cb_t CB = { .save_peers = no_save, .save_server = no_server, .write_replay = no_replay, .log = on_log };
    ctl_resp_t *r;
    CHECK(ctl_resp_new(&r, C, &CB, "ns1", g_seed[0], next ? g_seed[1] : NULL, 100000000, CTL_MSEC, NOW) == CTL_OK);
    return r;
}

/* three peers with everything that a peer can have, and two revoked keys */
static ctl_resp_t *filled(void) {
    ctl_resp_t *r = responder(true);
    for (int i = 0; i < 3; i++) {
        ctl_sigkey_t k[2];
        uint8_t loc[2][16], seed[32];
        char name[8];
        snprintf(name, sizeof(name), "peer%d", i);
        for (int j = 0; j < 2; j++) {
            t_fill(seed, 32);
            t_fill(loc[j], 16);
            CHECK(ctl_sig_from_seed(C, seed, &k[j]) == CTL_OK);
        }
        ctl_peer_load_t p = { .name = name, .rights = 1u << i, .next_acked = i == 1, .key[0] = { CTL_KEY_ACTIVE, 7, k[0].pk }, .loc[0] = { .used = true, .locator = loc[0] } };
        if (i == 0) {                                                    /* its new key is not used yet */
            p.key[1].state = CTL_KEY_PENDING;
            p.key[1].since = 1234567;
            p.key[1].pk = k[1].pk;
            p.loc[1].used = true;
            p.loc[1].key = 1;
            p.loc[1].locator = loc[1];
        } else if (i == 1) {                                             /* the server's next key */
            p.loc[1].used = true;
            p.loc[1].server = 1;
            p.loc[1].locator = loc[1];
        }
        CHECK(ctl_resp_load_peer(r, &p, NOW) == i);
        ctl_sig_free(&k[0]);
        ctl_sig_free(&k[1]);
    }
    uint8_t h[48];
    for (int i = 0; i < 2; i++) {
        t_fill(h, 48);
        CHECK(ctl_resp_load_revoked(r, h) == CTL_OK);
    }
    return r;
}

static void peers_file(void) {
    uint8_t *a, *b;
    size_t n, m;
    ctl_resp_t *r = filled(), *s;
    CHECK(st_peers_put(C, r, &a, &n) == CTL_OK && n < ST_PEERS_MAX);
    s = responder(true);
    CHECK(st_peers_load(C, a, n, s, NOW) == CTL_OK);
    CHECK(s->peer[0].state[1] == CTL_KEY_PENDING && s->peer[0].since[1] == 1234567 && s->peer[1].next_acked && s->peer[2].rights == 4 && s->nrevoked == 2);
    CHECK(memcmp(s->revoked, r->revoked, 96) == 0 && memcmp(s->peer[2].key[0].h, r->peer[2].key[0].h, 48) == 0);
    /* and the same once the replay table is loaded */
    static uint8_t none[CTL_REPLAY_FILE];
    ctl_resp_load_replay(s, none, sizeof(none), NOW);
    CHECK(st_peers_put(C, s, &b, &m) == CTL_OK && m == n && memcmp(a, b, n) == 0);
    free(b);
    ctl_resp_free(s);
    /* cut anywhere, one octet changed anywhere, one too many */
    s = responder(true);
    uint8_t *const c = malloc(n + 1);
    CHECK(c);
    memcpy(c, a, n);
    c[n] = 0;
    for (size_t i = 0; i < n; i += i < 200 || i > n - 200 ? 1 : 7) {
        CHECK(st_peers_load(C, c, i, s, NOW) == CTL_ERR);
        c[i] ^= 1;
        CHECK(st_peers_load(C, c, n, s, NOW) == CTL_ERR);
        c[i] ^= 1;
    }
    CHECK(st_peers_load(C, c, n + 1, s, NOW) == CTL_ERR);
    for (int i = 0; i < CTL_PEERS; i++) CHECK(!s->peer[i].used);         /* nothing of a damaged file was taken */
    CHECK(s->nrevoked == 0);
    /* the same on the TLVs alone, as if the sum were right: no read past the end (ASan), and no part that is not whole */
    const size_t body = n - PEERS_HDR - CTL_HASH_LEN;
    CHECK(walk(c + PEERS_HDR, body, NULL, NOW) == CTL_OK);
    for (size_t i = 1; i < body; i++) {
        uint8_t *const x = malloc(i);
        CHECK(x);
        memcpy(x, c + PEERS_HDR, i);
        const int rc = walk(x, i, NULL, NOW);
        size_t off = 0;
        ctl_tlv_t t;
        int whole;
        while ((whole = ctl_tlv_next(x, i, &off, &t)) == 1) {}
        CHECK((rc == CTL_OK) == (whole == 0));
        free(x);
    }
    CHECK(st_peers_load(C, c, n, s, NOW) == CTL_OK);
    CHECK(st_peers_load(C, c, n, s, NOW) == CTL_ERR);                    /* the names are taken: what cannot be is refused by the responder too */
    free(c);
    free(a);
    ctl_resp_free(s);
    ctl_resp_free(r);
}

/* the TLVs of a file with one peer, changed by the test, under a sum that is right */
static int crafted(const uint8_t *tlv, size_t len, bool in_peer) {
    static uint8_t b[20000];
    size_t o = PEERS_HDR;
    memcpy(b, PEERS_MAGIC, 8);
    if (in_peer) CHECK(ctl_tlv_put(b, sizeof(b), &o, T_PEER, tlv, len) == CTL_OK);
    else {
        memcpy(b + o, tlv, len);
        o += len;
    }
    ctl_put64(b + 8, o - PEERS_HDR);
    CHECK(ctl_hash1(C, b, o, b + o) == CTL_OK);
    ctl_resp_t *r = responder(true);
    const int rc = st_peers_load(C, b, o + CTL_HASH_LEN, r, NOW);
    ctl_resp_free(r);
    return rc;
}

static void peers_wrong(void) {
    static uint8_t b[9000], key[KEY_LEN], loc[LOC_LEN + 1];
    ctl_sigkey_t k;
    uint8_t seed[32], one = 1, two = 2;
    t_fill(seed, 32);
    CHECK(ctl_sig_from_seed(C, seed, &k) == CTL_OK);
    key[1] = CTL_KEY_ACTIVE;
    memcpy(key + 10, k.pk, CTL_PK_LEN);
    t_fill(loc + 2, 16);
#define P(tag, v, n) CHECK(ctl_tlv_put(b, sizeof(b), &o, (tag), (v), (n)) == CTL_OK)
#define PEER(body) do { size_t o = 0; body CHECK(crafted(b, o, true) == want); } while (0)
    int want = CTL_OK;
    PEER(P(T_NAME, "a", 1); P(T_RIGHTS, "\0\0\0\x7f", 4); P(T_ACKED, &one, 1); P(T_KEY, key, KEY_LEN); P(T_LOC, loc, LOC_LEN););
    want = CTL_ERR;
    PEER(P(T_RIGHTS, "\0\0\0\x7f", 4); P(T_ACKED, &one, 1); P(T_KEY, key, KEY_LEN); P(T_LOC, loc, LOC_LEN););                           /* without a name */
    PEER(P(T_NAME, "a", 1); P(T_ACKED, &one, 1); P(T_KEY, key, KEY_LEN); P(T_LOC, loc, LOC_LEN););                                       /* without rights */
    PEER(P(T_NAME, "a", 1); P(T_RIGHTS, "\0\0\0\x7f", 4); P(T_KEY, key, KEY_LEN); P(T_LOC, loc, LOC_LEN););
    PEER(P(T_NAME, "a", 1); P(T_NAME, "b", 1); P(T_RIGHTS, "\0\0\0\x7f", 4); P(T_ACKED, &one, 1); P(T_KEY, key, KEY_LEN););              /* a name twice */
    PEER(P(T_NAME, "a b", 3); P(T_RIGHTS, "\0\0\0\x7f", 4); P(T_ACKED, &one, 1); P(T_KEY, key, KEY_LEN););
    PEER(P(T_NAME, "a\0b", 3); P(T_RIGHTS, "\0\0\0\x7f", 4); P(T_ACKED, &one, 1); P(T_KEY, key, KEY_LEN););
    PEER(P(T_NAME, "a", 1); P(T_RIGHTS, "\0\0\0\x80", 4); P(T_ACKED, &one, 1); P(T_KEY, key, KEY_LEN););                                 /* a right that nobody knows */
    PEER(P(T_NAME, "a", 1); P(T_RIGHTS, "\0\0\x7f", 3); P(T_ACKED, &one, 1); P(T_KEY, key, KEY_LEN););
    PEER(P(T_NAME, "a", 1); P(T_RIGHTS, "\0\0\0\x7f", 4); P(T_ACKED, &two, 1); P(T_KEY, key, KEY_LEN););
    PEER(P(T_NAME, "a", 1); P(T_RIGHTS, "\0\0\0\x7f", 4); P(T_ACKED, &one, 1); P(T_KEY, key, KEY_LEN); P(99, "x", 1););                  /* a TLV of a later version */
    PEER(P(T_NAME, "a", 1); P(T_RIGHTS, "\0\0\0\x7f", 4); P(T_ACKED, &one, 1););                                                         /* without a key */
    PEER(P(T_NAME, "a", 1); P(T_RIGHTS, "\0\0\0\x7f", 4); P(T_ACKED, &one, 1); P(T_KEY, key, KEY_LEN); P(T_KEY, key, KEY_LEN););         /* one place twice */
    PEER(P(T_NAME, "a", 1); P(T_RIGHTS, "\0\0\0\x7f", 4); P(T_ACKED, &one, 1); P(T_KEY, key, KEY_LEN - 1););
    key[1] = 3;
    PEER(P(T_NAME, "a", 1); P(T_RIGHTS, "\0\0\0\x7f", 4); P(T_ACKED, &one, 1); P(T_KEY, key, KEY_LEN););
    key[1] = CTL_KEY_ACTIVE;
    key[0] = 2;
    PEER(P(T_NAME, "a", 1); P(T_RIGHTS, "\0\0\0\x7f", 4); P(T_ACKED, &one, 1); P(T_KEY, key, KEY_LEN););
    key[0] = 0;
#define LOC(n) PEER(P(T_NAME, "a", 1); P(T_RIGHTS, "\0\0\0\x7f", 4); P(T_ACKED, &one, 1); P(T_KEY, key, KEY_LEN); P(T_LOC, loc, (n)););
    LOC(LOC_LEN - 1);
    LOC(LOC_LEN + 1);
    PEER(P(T_NAME, "a", 1); P(T_RIGHTS, "\0\0\0\x7f", 4); P(T_ACKED, &one, 1); P(T_KEY, key, KEY_LEN); P(T_LOC, loc, LOC_LEN); P(T_LOC, loc, LOC_LEN); P(T_LOC, loc, LOC_LEN););
#undef LOC
    size_t o = 0;
    P(T_REVOKED, key, 47);
    CHECK(crafted(b, o, false) == CTL_ERR);
    o = 0;
    P(T_REVOKED, key, 0);
    CHECK(crafted(b, o, false) == CTL_ERR);
    o = 0;
    P(T_REVOKED, key, 48);
    CHECK(crafted(b, o, false) == CTL_OK);
    P(T_REVOKED, key, 48);
    CHECK(crafted(b, o, false) == CTL_ERR);
    o = 0;
    P(8, key, 48);
    CHECK(crafted(b, o, false) == CTL_ERR);
#undef PEER
#undef P
    ctl_sig_free(&k);
}

/* the largest file there can be */
static void peers_full(void) {
    ctl_resp_t *r = responder(false);
    uint8_t h[48] = { 0 }, *a;
    size_t n;
    for (uint32_t i = 0; i < CTL_REVOKED_MAX; i++) {
        ctl_put32(h, i);
        CHECK(ctl_resp_load_revoked(r, h) == CTL_OK);
    }
    for (int i = 0; i < CTL_PEERS; i++) {
        char name[64];
        uint8_t loc[2][16], pk[2][CTL_PK_LEN];
        memset(name, 'n', 63);
        name[63] = 0;
        snprintf(name, 6, "%05u", (unsigned)i % 100000);
        name[5] = '-';
        t_fill(loc, sizeof(loc));
        t_fill(pk, sizeof(pk));
        ctl_peer_load_t p = { .name = name, .rights = CTL_R_ALL };
        for (int j = 0; j < 2; j++) {
            p.key[j].state = j ? CTL_KEY_PENDING : CTL_KEY_ACTIVE;
            p.key[j].pk = pk[j];
            p.loc[j].used = true;
            p.loc[j].key = (uint8_t)j;
            p.loc[j].locator = loc[j];
        }
        CHECK(ctl_resp_load_peer(r, &p, NOW) == i);
    }
    CHECK(st_peers_put(C, r, &a, &n) == CTL_OK && n < ST_PEERS_MAX && st_write(g_dir, "peers", a, n) == CTL_OK);
    free(a);
    ctl_resp_free(r);
    CHECK(st_read(g_dir, "peers", ST_PEERS_MAX, &a, &n) == CTL_OK);
    r = responder(false);
    CHECK(st_peers_load(C, a, n, r, NOW) == CTL_OK && r->nrevoked == CTL_REVOKED_MAX && r->peer[CTL_PEERS - 1].used && ctl_get32(r->revoked[5]) == 5);
    /* one more: the oldest goes, and it is said */
    CHECK(g_warnings == 0);
    ctl_put32(h, 77777);
    CHECK(ctl_resp_load_revoked(r, h) == CTL_OK && r->nrevoked == CTL_REVOKED_MAX && ctl_get32(r->revoked[0]) == 1 && ctl_get32(r->revoked[CTL_REVOKED_MAX - 1]) == 77777 && g_warnings == 1);
    st_free(a, n);
    ctl_resp_free(r);
    CHECK(unlinkat(g_dir, "peers", 0) == 0);
}

static void replay_file(void) {
    static uint8_t b[CTL_REPLAY_FILE], rec[CTL_REPLAY_REC];
    size_t have = 99;
    struct stat st;
    memset(&F, 0, sizeof(F));
    F.cut = true;
    int fd = st_replay_open(g_dir, b, &have);
    F.cut = false;
    CHECK(fd >= 0 && have == 0 && F.fsyncs == 2 && fstat(fd, &st) == 0 && st.st_size == CTL_REPLAY_FILE);
    t_fill(rec, sizeof(rec));
    CHECK(st_replay_write(fd, 64 * 3, rec) == CTL_OK && st_replay_write(fd, CTL_REPLAY_FILE - 64, rec) == CTL_OK);
    F.fdatasync = 1;
    CHECK(st_replay_write(fd, 0, rec) == CTL_ERR_IO);
    F.pwrite = 1;
    CHECK(st_replay_write(fd, 0, rec) == CTL_ERR_IO);
    close(fd);
    F.fsyncs = 0;
    fd = st_replay_open(g_dir, b, &have);
    CHECK(fd >= 0 && have == CTL_REPLAY_FILE && F.fsyncs == 0 && memcmp(b + 192, rec, 64) == 0 && memcmp(b + CTL_REPLAY_FILE - 64, rec, 64) == 0);
    /* cut in the second area: the first one is read, the rest is zero, and the file has its size again */
    CHECK(ftruncate(fd, CTL_REPLAY_AREA + 100) == 0 && close(fd) == 0);
    fd = st_replay_open(g_dir, b, &have);
    CHECK(fd >= 0 && have == CTL_REPLAY_AREA + 100 && memcmp(b + 192, rec, 64) == 0 && ctl_is_zero(b + CTL_REPLAY_FILE - 64, 64) && fstat(fd, &st) == 0 && st.st_size == CTL_REPLAY_FILE);
    CHECK(ftruncate(fd, CTL_REPLAY_FILE + 5) == 0 && close(fd) == 0);
    F.ftruncate = 1;
    CHECK(st_replay_open(g_dir, b, &have) == -1 && errno == EIO);
    fd = st_replay_open(g_dir, b, &have);
    CHECK(fd >= 0 && have == CTL_REPLAY_FILE && fstat(fd, &st) == 0 && st.st_size == CTL_REPLAY_FILE);
    CHECK(ftruncate(fd, 0) == 0 && close(fd) == 0);
    F.pwrite = 1;                                                        /* the disk is full: known at the start, not at the first handshake */
    CHECK(st_replay_open(g_dir, b, &have) == -1 && errno == ENOSPC);
    F.fsync = 1;
    CHECK(st_replay_open(g_dir, b, &have) == -1 && errno == EIO);
    CHECK(unlinkat(g_dir, "replay", 0) == 0 && mkdirat(g_dir, "replay", 0700) == 0 && st_replay_open(g_dir, b, &have) == -1 && unlinkat(g_dir, "replay", AT_REMOVEDIR) == 0);
    CHECK(mkfifoat(g_dir, "replay", 0600) == 0 && st_replay_open(g_dir, b, &have) == -1 && errno == EINVAL && unlinkat(g_dir, "replay", 0) == 0);
}

int main(void) {
    printf("Running tests of the state files of karidns-ctrl...\n");
    t_fake_pq = true;
    CHECK(ctl_crypto_new(&C) != CTL_ERR);
    t_fill(g_seed, sizeof(g_seed));
    RUN(directory);
    RUN(durable_write);
    RUN(key_files);
    RUN(versions);
    RUN(peers_file);
    RUN(peers_wrong);
    RUN(peers_full);
    RUN(replay_file);
    char p[200];
    snprintf(p, sizeof(p), "%s/state", g_top);
    CHECK(files() == 0 && rmdir(p) == 0 && rmdir(g_top) == 0);
    ctl_crypto_free(C);
    printf("[PASS] ctrl_state\n");
    return 0;
}
