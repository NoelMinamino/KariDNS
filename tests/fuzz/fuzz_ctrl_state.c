/*
 * fuzz_ctrl_state.c - libFuzzer harness for the state files of karidns-ctrl (src/ctrld/ctrl_state.c).  The first octet says which file the rest is.  The sum of
 * the file is made right, because no input would ever pass it otherwise.  What is accepted and written again is accepted once more, as the same octets.
 */
#include "../ctl_fake_pq.h"
#include "../../src/ctrld/ctrl_state.c"
#include "ctrl_client.h"

#define MUST(c) do { if (!(c)) { fprintf(stderr, "line %d: %s\n", __LINE__, #c); abort(); } } while (0)

static ctl_crypto_t *C;
static const ctl_now_t NOW = { 1000 * CTL_SEC, 1800000000ULL * CTL_SEC };
static int no_write(void *arg, size_t off, const uint8_t rec[CTL_REPLAY_REC]) {
    (void)arg;
    (void)rec;
    MUST(off % CTL_REPLAY_REC == 0 && off + CTL_REPLAY_REC <= CTL_REPLAY_FILE);
    return CTL_OK;
}
static int no_save(void *arg) { (void)arg; return CTL_OK; }

static ctl_resp_t *responder(void) {
    static const ctl_resp_cb_t CB = { .save_peers = no_save, .write_replay = no_write };
    static const uint8_t seed[32] = { 1 }, next[32] = { 2 };
    ctl_resp_t *r;
    MUST(ctl_resp_new(&r, C, &CB, "ns1", seed, next, 100000000, CTL_MSEC, NOW) == CTL_OK);
    return r;
}

static void peers(uint8_t *f, size_t len) {
    if (len < PEERS_HDR + CTL_HASH_LEN) return;
    memcpy(f, PEERS_MAGIC, 8);
    ctl_put64(f + 8, len - PEERS_HDR - CTL_HASH_LEN);
    MUST(ctl_hash1(C, f, len - CTL_HASH_LEN, f + len - CTL_HASH_LEN) == CTL_OK);
    if (walk(f + PEERS_HDR, len - PEERS_HDR - CTL_HASH_LEN, NULL, NOW) != CTL_OK) return;
    ctl_resp_t *r = responder(), *s;
    if (st_peers_load(C, f, len, r, NOW) == CTL_OK) {
        uint8_t *a, *b;
        size_t n, m;
        MUST(st_peers_put(C, r, &a, &n) == CTL_OK);
        s = responder();
        MUST(st_peers_load(C, a, n, s, NOW) == CTL_OK && st_peers_put(C, s, &b, &m) == CTL_OK && m == n && memcmp(a, b, n) == 0);
        free(a);
        free(b);
        ctl_resp_free(s);
    }
    ctl_resp_free(r);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!C) {
        t_fake_pq = true;
        MUST(ctl_crypto_new(&C) != CTL_ERR);
    }
    if (size < 1 || size > 100000) return 0;
    uint8_t *const f = malloc(size);
    MUST(f);
    memcpy(f, data + 1, size - 1);
    const size_t len = size - 1;
    if (data[0] % 4 == 3) {                                              /* a profile of the client: it is a file, or comes from the caller */
        static profile_t p, q;
        char err[200];
        if (profile_get(&p, (const char *)f, len, err, sizeof(err))) {
            cj_out_t o;
            cj_out_init(&o, PROFILE_MAX);
            profile_put(&p, &o);
            MUST(!o.bad && profile_get(&q, o.p, o.len, err, sizeof(err)) && memcmp(&p, &q, sizeof(p)) == 0);
            cj_out_free(&o);
        }
    } else if (data[0] % 4 == 0) {
        peers(f, len);
    } else if (data[0] % 4 == 1) {
        st_key_t k;
        uint8_t again[ST_KEY_LEN];
        if (len == ST_KEY_LEN) MUST(ctl_hash1(C, f, 72, f + 72) == CTL_OK);
        if (st_key_get(C, f, len, ST_SERVER_KEY, &k) == CTL_OK) MUST(st_key_put(C, again, ST_SERVER_KEY, k.seed, k.have_next ? k.next : NULL) == CTL_OK && memcmp(again, f, ST_KEY_LEN) == 0);
    } else {
        static ctl_replay_t r;
        static uint8_t loc[4][CTL_LOCATOR_LEN];
        int idx[4];
        for (int i = 0; i < 4; i++) if (len >= (size_t)(i + 1) * 64) memcpy(loc[i], f + 64 * i, 16);
        for (int i = 0; i < 4; i++) loc[i][15] = (uint8_t)i;
        ctl_replay_init(&r, C, NOW, no_write, NULL);
        const unsigned bad = ctl_replay_load(&r, f, len, (const uint8_t (*)[CTL_LOCATOR_LEN])loc, 4, NOW, idx);
        MUST(bad <= 4);
        for (int i = 0; i < 4; i++) MUST(idx[i] >= 0 && idx[i] < CTL_REPLAY_RECORDS && r.rec[idx[i]].used);
    }
    free(f);
    return 0;
}
