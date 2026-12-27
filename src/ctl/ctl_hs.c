/*
 * ctl_hs.c - handshake, enrollment and rotation (docs/kdctl1-spec.md 7, 9, 10).  See ctl_hs.h.
 */
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>

#include "../lib/dns_siphash.h"
#include "ctl_hs.h"

/* the plaintext of HS2 is params_R || sig_R, that of EN2 params_R || locator || pk_R || name_R || sig_R */
#define HS2_OFF_SIG CTL_PARAMS_LEN
#define PLAIN_MAX CTL_E2_PLAIN_LEN

static bool fresh_index(uint8_t p[4]) { return ctl_rand(p, 4) == CTL_OK; }

/* tags every fragment of a body and gives it to `put` */
static int seal_datagram(ctl_crypto_t *c, const uint8_t ftk[CTL_HASH_LEN], uint8_t *out, uint8_t type, unsigned index, uint64_t ts, const uint8_t *locator, const uint8_t *hs_id, const uint8_t *body, size_t *len) {
    const size_t n = ctl_frag_put(out, type, index, ts, locator, hs_id, body);
    *len = n + CTL_TAG_LEN;
    return ctl_tag_put(c, ftk, out, n);
}

/* === initiator ============================================================================================================================ */

int ctl_init_connect(ctl_init_t *i, ctl_crypto_t *c, const ctl_sigkey_t *self, const uint8_t server_pk[CTL_PK_LEN], const uint8_t locator[CTL_LOCATOR_LEN]) {
    memset(i, 0, sizeof(*i));
    i->c = c;
    i->self = self;
    memcpy(i->locator, locator, CTL_LOCATOR_LEN);
    const int r = ctl_sig_from_pub(c, server_pk, &i->server);
    return r == CTL_OK ? ctl_ftk(c, i->server.h, self->h, locator, &i->ftk) : r;
}

int ctl_init_enroll(ctl_init_t *i, ctl_crypto_t *c, const ctl_sigkey_t *self, const char *code, const char *name) {
    uint8_t secret[CTL_CODE_SECRET];
    memset(i, 0, sizeof(*i));
    i->c = c;
    i->self = self;
    i->enroll = true;
    if (!ctl_crypto_has_pq(c)) return CTL_ERR_NO_PQ;
    int r = ctl_name_put(i->name_i, name);
    if (r == CTL_OK) r = ctl_code_get(c, code, secret, i->fpr_r);
    if (r == CTL_OK) r = ctl_enroll_keys(c, secret, &i->en);
    OPENSSL_cleanse(secret, sizeof(secret));
    if (r != CTL_OK) return r;
    memcpy(i->locator, i->en.eid, CTL_LOCATOR_LEN);
    i->ftk = i->en.ftk;
    return CTL_OK;
}

static void attempt_free(ctl_attempt_t **a) {
    if (!*a) return;
    ctl_eph_free(&(*a)->eph);
    OPENSSL_cleanse(*a, sizeof(**a));
    free(*a);
    *a = NULL;
}

void ctl_init_free(ctl_init_t *i) {
    attempt_free(&i->att[0]);
    attempt_free(&i->att[1]);
    ctl_sig_free(&i->server);
    OPENSSL_cleanse(i, sizeof(*i));
}

/* the body of HS1 or EN1, signed; the ephemeral keys are in a->eph */
static int attempt_body(ctl_init_t *i, ctl_attempt_t *a, uint8_t body[CTL_BODY_MAX]) {
    const uint8_t type = i->enroll ? CTL_EN1 : CTL_HS1;
    uint8_t hdr[CTL_HDR_LEN];
    memset(body, 0, CTL_BODY_MAX);
    ctl_hdr(hdr, type, a->ts, i->locator, a->hs_id);
    memcpy(body, a->eph.ek, CTL_EK_LEN);
    memcpy(body + CTL_OFF_X, a->eph.x, CTL_X_LEN);
    if (!i->enroll) {
        ctl_params_put(body + CTL_OFF_REST, &a->params);
        int r = ctl_th1(i->c, hdr, i->self->h, i->server.h, body, a->th1);
        if (r == CTL_OK) r = ctl_sign(i->c, i->self, a->th1, CTL_CTX_HS1, a->sig_i);
        memcpy(body + CTL_HS1_OFF_SIG, a->sig_i, CTL_SIG_LEN);
        return r;
    }
    uint8_t plain[CTL_E1_PLAIN_LEN], ctx[CTL_HASH_LEN], key[CTL_KEY_LEN], iv[CTL_IV_LEN];
    ctl_params_put(plain, &a->params);
    memcpy(plain + CTL_E1_OFF_PK, i->self->pk, CTL_PK_LEN);
    memcpy(plain + CTL_E1_OFF_NAME, i->name_i, CTL_NAME_LEN);
    int r = ctl_e1(i->c, hdr, i->fpr_r, body, plain, a->th1);
    if (r == CTL_OK) r = ctl_sign(i->c, i->self, a->th1, CTL_CTX_EN1, a->sig_i);
    memcpy(plain + CTL_E1_OFF_SIG, a->sig_i, CTL_SIG_LEN);
    if (r == CTL_OK) r = ctl_en1_ctx(i->c, hdr, body, ctx);
    if (r == CTL_OK) r = ctl_sealed_key(i->c, i->en.prk_e, CTL_EN1, ctx, key, iv);
    if (r == CTL_OK) r = ctl_seal(i->c, key, iv, hdr, sizeof(hdr), plain, sizeof(plain), body + CTL_OFF_REST);
    OPENSSL_cleanse(key, sizeof(key));
    return r;
}

static void attempt_send(ctl_init_t *i, const ctl_attempt_t *a) {
    const uint8_t type = i->enroll ? CTL_EN1 : CTL_HS1;
    for (unsigned k = 0; k < ctl_frag_count(type); k++) i->send(i->arg, &i->remote, &i->local, a->dgram[k], ctl_frag_dgram_len(type, k));
}

static int attempt_new(ctl_init_t *i, ctl_now_t now, uint64_t *ahead) {
    const uint8_t type = i->enroll ? CTL_EN1 : CTL_HS1;
    const uint64_t ts = i->last_sent + 1 > now.wall ? i->last_sent + 1 : now.wall;
    if (ts - now.wall > CTL_CLOCK_WINDOW) {
        *ahead = ts - now.wall;
        return CTL_ERR_LIMIT;
    }
    uint64_t mono = now.mono;                                            /* the times to wait begin when the message leaves */
    if (i->save_last_sent && i->save_last_sent(i->arg, ts, &mono) != CTL_OK) return CTL_ERR_IO;
    i->last_sent = ts;
    ctl_attempt_t *a = calloc(1, sizeof(*a));
    if (!a) return CTL_ERR;
    a->used = true;
    a->ts = ts;
    a->sent = mono;
    ctl_cand_init(&a->cand, i->enroll ? CTL_EN2 : CTL_HS2);
    uint8_t body[CTL_BODY_MAX], idx[4];
    int r = ctl_rand_reseed() == CTL_OK && fresh_index(idx) && ctl_rand(a->hs_id, CTL_HSID_LEN) == CTL_OK ? CTL_OK : CTL_ERR;
    ctl_params_default(&a->params, false, r == CTL_OK && ctl_get32(idx) ? ctl_get32(idx) : 1);
    if (r == CTL_OK) r = ctl_eph_new(i->c, &a->eph);
    if (r == CTL_OK) r = attempt_body(i, a, body);
    for (unsigned k = 0; r == CTL_OK && k < ctl_frag_count(type); k++) {
        size_t n;
        r = seal_datagram(i->c, i->ftk.i2r, a->dgram[k], type, k, ts, i->locator, a->hs_id, body, &n);
    }
    if (r != CTL_OK) {
        attempt_free(&a);
        return r;
    }
    attempt_free(&i->att[1]);
    i->att[1] = i->att[0];
    i->att[0] = a;
    i->attempts++;
    i->next_attempt = mono + (i->attempts == 1 ? 3 : i->attempts == 2 ? 6 : 12) * CTL_SEC;
    attempt_send(i, a);
    return CTL_OK;
}

int ctl_init_tick(ctl_init_t *i, ctl_now_t now, uint64_t *ahead) {
    if (i->done) return CTL_OK;
    if (!i->att[0] || now.mono >= i->next_attempt) return attempt_new(i, now, ahead);
    ctl_attempt_t *a = i->att[0];
    if (!a->resent && now.mono >= a->sent + CTL_RESEND) {                /* the stored bytes: signing or sealing again is forbidden (6.3) */
        a->resent = true;
        attempt_send(i, a);
    }
    return CTL_OK;
}

uint64_t ctl_init_deadline(const ctl_init_t *i) {
    if (i->done) return UINT64_MAX;
    if (!i->att[0]) return 0;
    return i->att[0]->resent ? i->next_attempt : i->att[0]->sent + CTL_RESEND;
}

/* the keys that belong to one (ct, x_R).  A tampered ct is no error here: what is derived then opens nothing (6.5). */
static int pair_derive(ctl_init_t *i, ctl_attempt_t *a, const uint8_t hdr[CTL_HDR_LEN], const uint8_t *body, ctl_pair_t *p) {
    uint8_t kpq[CTL_KPQ_LEN], kec[CTL_KEC_LEN];
    int r = ctl_kem_decap(i->c, a->eph.kem, body, kpq);
    if (r == CTL_OK) r = ctl_p384_derive(i->c, a->eph.ec, body + CTL_OFF_X, CTL_X_LEN, kec);
    if (r == CTL_OK) r = ctl_th2(i->c, a->th1, a->sig_i, hdr, body, p->th2);
    if (r == CTL_OK) r = ctl_prk(i->c, i->enroll ? i->en.en_salt : NULL, kpq, kec, p->prk);
    if (r == CTL_OK) r = ctl_sealed_key(i->c, p->prk, i->enroll ? CTL_EN2 : CTL_HS2, p->th2, p->key, p->iv);
    OPENSSL_cleanse(kpq, sizeof(kpq));
    OPENSSL_cleanse(kec, sizeof(kec));
    p->ready = r == CTL_OK;
    return r;
}

/* sig_R over th3 / e3, and in EN2 the key that it is checked with */
static bool answer_signed(ctl_init_t *i, const ctl_pair_t *p, const uint8_t *plain, ctl_sigkey_t *k) {
    const size_t off = i->enroll ? CTL_E2_OFF_SIG : HS2_OFF_SIG;
    uint8_t th3[CTL_HASH_LEN];
    if (ctl_th_next(i->c, p->th2, plain, off, th3) != CTL_OK) return false;
    if (!i->enroll) return ctl_verify(i->c, &i->server, th3, CTL_CTX_HS2, plain + off) == CTL_OK;
    if (ctl_sig_from_pub(i->c, plain + CTL_E2_OFF_PK, k) != CTL_OK) return false;
    return memcmp(k->h, i->fpr_r, CTL_FPR_LEN) == 0 && memcmp(k->h, i->self->h, CTL_HASH_LEN) != 0 && ctl_verify(i->c, k, th3, CTL_CTX_EN2, plain + off) == CTL_OK;
}

/* one combination of fragments: 1 it is the server's answer */
static int answer_try(ctl_init_t *i, ctl_attempt_t *a, const uint8_t *body, unsigned pair) {
    const uint8_t type = i->enroll ? CTL_EN2 : CTL_HS2;
    const size_t sealed = i->enroll ? CTL_EN2_SEALED_LEN : CTL_HS2_SEALED_LEN;
    uint8_t hdr[CTL_HDR_LEN], plain[PLAIN_MAX], th4[CTL_HASH_LEN];
    ctl_pair_t *p = &a->pair[pair];
    ctl_sigkey_t k = { .pkey = NULL };
    ctl_hdr(hdr, type, a->ts, i->locator, a->hs_id);
    if (!p->ready && pair_derive(i, a, hdr, body, p) != CTL_OK) {
        ctl_cand_bad_pair(&a->cand, pair);
        return 0;
    }
    if (ctl_open(i->c, p->key, p->iv, hdr, sizeof(hdr), body + CTL_OFF_REST, sealed, plain) != CTL_OK) return 0;
    a->verified++;
    bool ok = answer_signed(i, p, plain, &k) && ctl_params_get(plain, true, &i->theirs) == CTL_OK;
    if (ok && i->enroll) ok = ctl_name_get(plain + CTL_E2_OFF_NAME, i->server_name) == CTL_OK;
    ok = ok && ctl_th_next(i->c, p->th2, body + CTL_OFF_REST, sealed, th4) == CTL_OK && ctl_traffic_keys(i->c, p->prk, th4, &i->traffic) == CTL_OK;
    if (!ok) {                                                           /* whoever made this pair is not the server: nothing else is tried with it */
        ctl_sig_free(&k);
        ctl_cand_bad_pair(&a->cand, pair);
        return 0;
    }
    if (i->enroll) {
        i->server = k;
        memcpy(i->new_locator, plain + CTL_E2_OFF_LOC, CTL_LOCATOR_LEN);
    }
    return 1;
}

int ctl_init_datagram(ctl_init_t *i, ctl_now_t now, const ctl_addr_t *src, const uint8_t *d, size_t len) {
    ctl_frag_t f;
    ctl_attempt_t *a = NULL;
    if (i->done || !ctl_addr_eq(src, &i->remote) || ctl_frag_parse(d, len, &f) != CTL_OK || f.type != (i->enroll ? CTL_EN2 : CTL_HS2)) return 0;
    for (int k = 0; k < 2; k++) {
        ctl_attempt_t *x = i->att[k];
        if (x && x->ts == f.timestamp && memcmp(x->hs_id, f.hs_id, CTL_HSID_LEN) == 0 && memcmp(i->locator, f.locator, CTL_LOCATOR_LEN) == 0) a = x;
    }
    if (!a || !ctl_tag_ok(i->c, i->ftk.r2i, d, f.signed_len)) {
        i->dropped++;
        return 0;
    }
    if (!ctl_cand_add(&a->cand, &f)) return 0;
    uint8_t body[CTL_BODY_MAX];
    unsigned pair;
    while (ctl_cand_next(&a->cand, body, &pair)) {
        if (answer_try(i, a, body, pair) != 1) {
            i->hs2_bad++;
            continue;
        }
        i->done = true;
        i->mine = a->params;
        i->rtt = a->resent ? 0 : now.mono - a->sent;
        attempt_free(&i->att[0]);
        attempt_free(&i->att[1]);
        return 1;
    }
    return 0;
}

int ctl_init_session(ctl_init_t *i, ctl_session_t *s, ctl_now_t now, uint64_t granularity) {
    if (!i->done) return CTL_ERR;
    const int r = ctl_session_init(s, true, 0, NULL, &i->traffic, &i->mine, &i->theirs, now.mono, i->rtt, granularity);
    if (r != CTL_OK) return r;
    s->enroll = i->enroll;
    s->remote = i->remote;
    s->local = i->local;
    s->conn.want_ping = true;
    OPENSSL_cleanse(&i->traffic, sizeof(i->traffic));
    return CTL_OK;
}

int ctl_rotate_request(ctl_crypto_t *c, const ctl_session_t *s, const ctl_sigkey_t *old_key, const ctl_sigkey_t *new_key, const uint8_t h_server[CTL_HASH_LEN], uint8_t out[CTL_ROTATE_TLVS]) {
    uint8_t m[CTL_HASH_LEN], sig[CTL_SIG_LEN];
    size_t o = 0;
    int r = ctl_rot_m(c, s->exp, CTL_ROLE_PEER, old_key->h, new_key->h, h_server, m);
    ctl_tlv_put(out, CTL_ROTATE_TLVS, &o, CTL_T_NEW_PUBKEY, new_key->pk, CTL_PK_LEN);
    if (r == CTL_OK) r = ctl_sign(c, old_key, m, CTL_CTX_ROT_OLD, sig);
    if (r == CTL_OK) r = ctl_tlv_put(out, CTL_ROTATE_TLVS, &o, CTL_T_SIG_OLD, sig, sizeof(sig));
    if (r == CTL_OK) r = ctl_sign(c, new_key, m, CTL_CTX_ROT_NEW, sig);
    return r == CTL_OK ? ctl_tlv_put(out, CTL_ROTATE_TLVS, &o, CTL_T_SIG_NEW, sig, sizeof(sig)) : r;
}

/* a new key in TLVs, with both signatures over m; the caller frees *k after CTL_OK */
static int rotation_check(ctl_crypto_t *c, const uint8_t exp[CTL_HASH_LEN], uint8_t role, const ctl_sigkey_t *old_key, const uint8_t h_other[CTL_HASH_LEN], const uint8_t *tlv, size_t len, ctl_sigkey_t *k) {
    ctl_tlv_t pk, so, sn;
    uint8_t m[CTL_HASH_LEN];
    if (!ctl_tlv_find(tlv, len, CTL_T_NEW_PUBKEY, &pk) || !ctl_tlv_find(tlv, len, CTL_T_SIG_OLD, &so) || !ctl_tlv_find(tlv, len, CTL_T_SIG_NEW, &sn)) return CTL_ERR;
    if (ctl_sig_from_pub(c, pk.val, k) != CTL_OK) return CTL_ERR;
    if (ctl_rot_m(c, exp, role, old_key->h, k->h, h_other, m) == CTL_OK && ctl_verify(c, old_key, m, CTL_CTX_ROT_OLD, so.val) == CTL_OK
        && ctl_verify(c, k, m, CTL_CTX_ROT_NEW, sn.val) == CTL_OK) return CTL_OK;
    ctl_sig_free(k);
    return CTL_ERR;
}

int ctl_next_key_check(ctl_crypto_t *c, const ctl_session_t *s, const ctl_sigkey_t *server, const uint8_t h_self[CTL_HASH_LEN], const uint8_t *tlv, size_t len, ctl_sigkey_t *next, uint8_t locator[CTL_LOCATOR_LEN]) {
    ctl_tlv_t t;
    if (!ctl_tlv_find(tlv, len, CTL_T_NEW_PUBKEY, &t)) return 0;
    if (!ctl_tlv_find(tlv, len, CTL_T_NEW_LOCATOR, &t)) return CTL_ERR;
    if (rotation_check(c, s->exp, CTL_ROLE_SERVER, server, h_self, tlv, len, next) != CTL_OK) return CTL_ERR;
    memcpy(locator, t.val, CTL_LOCATOR_LEN);
    return 1;
}

/* === responder: tables ======================================================================================================================= */

static void say(ctl_resp_t *r, int level, const char *what, const char *peer) {
    char t[256];
    if (!r->cb.log) return;
    snprintf(t, sizeof(t), "%s%s%s", peer ? "peer " : "", peer ? peer : "", what);
    r->cb.log(r->cb.arg, level, t);
}

/* what somebody outside can bring about again and again is said once a minute at most */
static bool minute(uint64_t *last, uint64_t mono) {
    if (*last && mono - *last < 60 * CTL_SEC) return false;
    *last = mono ? mono : 1;
    return true;
}

/* writes `peers`, for every change of it: whatever the change was, a revocation that could not be stored before is in the file now */
static int peers_save(void *arg) {
    ctl_resp_t *r = arg;
    const int rc = r->cb.save_peers(r->cb.arg);
    if (rc == CTL_OK && r->unsaved) {
        r->unsaved = false;
        say(r, CTL_LOG_NOTICE, "the revocation or removal that could not be stored before is stored now", NULL);
    }
    return rc;
}

static unsigned loc_slot(const ctl_resp_t *r, const uint8_t *locator) { return (unsigned)(dns_siphash24(locator, CTL_LOCATOR_LEN, r->hash_key) % CTL_LOC_HASH); }

/* at most 512 of 1,024 places are used, so a probe always ends */
static int loc_find(const ctl_resp_t *r, const uint8_t *locator) {
    for (unsigned h = loc_slot(r, locator); r->loc_hash[h]; h = (h + 1) % CTL_LOC_HASH) {
        const int i = r->loc_hash[h] - 1;
        if (memcmp(r->loc[i].locator, locator, CTL_LOCATOR_LEN) == 0) return i;
    }
    return -1;
}

static void loc_rehash(ctl_resp_t *r) {
    memset(r->loc_hash, 0, sizeof(r->loc_hash));
    for (unsigned i = 0; i < CTL_LOCATORS; i++) {
        if (!r->loc[i].used) continue;
        unsigned h = loc_slot(r, r->loc[i].locator);
        while (r->loc_hash[h]) h = (h + 1) % CTL_LOC_HASH;
        r->loc_hash[h] = (uint16_t)(i + 1);
    }
}

static int loc_of(const ctl_resp_t *r, unsigned peer, int key, int server) {      /* -1: any */
    for (int i = 0; i < CTL_LOCATORS; i++) {
        const ctl_loc_t *l = &r->loc[i];
        if (l->used && l->peer == peer && (key < 0 || l->key == key) && (server < 0 || l->server == server)) return i;
    }
    return -1;
}

static int loc_add(ctl_resp_t *r, unsigned peer, unsigned key, unsigned server, const uint8_t *locator, int replay, uint64_t mono) {
    for (int i = 0; i < CTL_LOCATORS; i++) {
        ctl_loc_t *l = &r->loc[i];
        if (l->used) continue;
        memset(l, 0, sizeof(*l));
        memcpy(l->locator, locator, CTL_LOCATOR_LEN);
        l->peer = (uint16_t)peer;
        l->key = (uint8_t)key;
        l->server = (uint8_t)server;
        l->replay = replay;
        ctl_loc_budget_init(&l->budget, mono);
        if (ctl_ftk(r->c, r->server[server].h, r->peer[peer].key[key].h, locator, &l->ftk) != CTL_OK) return -1;
        l->used = true;
        loc_rehash(r);
        return i;
    }
    return -1;
}

/* a locator that has left `peers` durably: its slots, its sessions and its record go */
static void loc_drop(ctl_resp_t *r, int i, const ctl_session_t *keep) {
    ctl_loc_t *l = &r->loc[i];
    ctl_reasm_drop(&r->reasm, l->locator, UINT64_MAX);
    ctl_sesstab_drop_all(&r->sess, -1, i, keep);
    if (l->replay >= 0) ctl_replay_release(&r->replay, l->replay);
    memset(l, 0, sizeof(*l));
    loc_rehash(r);
}

int ctl_resp_find_peer(const ctl_resp_t *r, const char *name) {
    for (int i = 0; i < CTL_PEERS; i++) if (r->peer[i].used && strcmp(r->peer[i].name, name) == 0) return i;
    return -1;
}

static int peer_place(const ctl_resp_t *r) {
    for (int i = 0; i < CTL_PEERS; i++) if (!r->peer[i].used) return i;
    return -1;
}

static void peer_clear(ctl_resp_t *r, unsigned i) {
    ctl_peer_t *p = &r->peer[i];
    ctl_sig_free(&p->key[0]);
    ctl_sig_free(&p->key[1]);
    ctl_rpc_forget_peer(&r->rpc, i);
    memset(p, 0, sizeof(*p));
}

/* writes `peers` as if this locator, and with it the key when `key_too`, did not exist; only then does it go from memory */
static int loc_retire(ctl_resp_t *r, int i, bool key_too, const ctl_session_t *keep) {
    ctl_loc_t *l = &r->loc[i];
    ctl_peer_t *p = &r->peer[l->peer];
    const uint8_t k = l->key, state = p->state[k];
    l->used = false;
    if (key_too) p->state[k] = CTL_KEY_NONE;
    const int rc = peers_save(r);
    l->used = true;
    if (rc != CTL_OK) {
        p->state[k] = state;
        return CTL_ERR_IO;
    }
    if (key_too) ctl_sig_free(&p->key[k]);
    loc_drop(r, i, keep);
    return CTL_OK;
}

/* the key rules of 9.3.  NULL: it can be used; else why not */
static const char *key_refused(const ctl_resp_t *r, const uint8_t h[CTL_HASH_LEN]) {
    for (unsigned i = 0; i < r->nrevoked; i++) if (memcmp(r->revoked[i], h, CTL_HASH_LEN) == 0) return "was revoked";
    if (memcmp(h, r->server[0].h, CTL_HASH_LEN) == 0 || (r->have_next && memcmp(h, r->server[1].h, CTL_HASH_LEN) == 0)) return "is the key of this server";
    for (unsigned i = 0; i < CTL_PEERS; i++) {
        const ctl_peer_t *p = &r->peer[i];
        for (int k = 0; p->used && k < 2; k++) if (p->state[k] && memcmp(p->key[k].h, h, CTL_HASH_LEN) == 0) return "belongs to a peer already";
    }
    return NULL;
}

/* === responder: handshake (7.2) =================================================================================================================== */

/* one complete HS1 or EN1 on its way through S7 to S15 */
typedef struct {
    ctl_now_t now;
    const ctl_addr_t *src, *dst;
    bool enroll;
    bool late;                                   /* EN1 with a timestamp that is not new: it can only close the window (9.3) */
    uint64_t ts;
    uint8_t locator[CTL_LOCATOR_LEN], hs_id[CTL_HSID_LEN], hdr[CTL_HDR_LEN];
    const uint8_t *body, *sig_i;
    int loc;                                     /* -1 for EN1 */
    unsigned peer, server;
    ctl_params_t params_i;
    uint8_t th1[CTL_HASH_LEN];
    uint8_t *plain;                              /* EN1: CTL_E1_PLAIN_LEN bytes */
} hs_in_t;

static void drop(ctl_resp_t *r, int why, uint64_t mono) {
    r->drops[why]++;
    ctl_gov_rejected(&r->budget, mono);
}

/* S9 for HS1 */
static bool hs1_genuine(ctl_resp_t *r, hs_in_t *h) {
    const ctl_loc_t *l = &r->loc[h->loc];
    const ctl_sigkey_t *k = &r->peer[l->peer].key[l->key];
    h->sig_i = h->body + CTL_HS1_OFF_SIG;
    return ctl_th1(r->c, h->hdr, k->h, r->server[h->server].h, h->body, h->th1) == CTL_OK && ctl_verify(r->c, k, h->th1, CTL_CTX_HS1, h->sig_i) == CTL_OK;
}

/* the window closes; every client that waits hears `status` (9.2 steps 8 and 9) */
static void window_close(ctl_resp_t *r, uint64_t mono, uint16_t status) {
    if (!r->win.open) return;
    for (int i = 0; i < CTL_CALLS; i++) {
        ctl_call_t *k = &r->rpc.call[i];
        if (k->used && k->running && k->op->op == CTL_OP_ENROLL_CONFIRM) ctl_rpc_finish(&r->rpc, k, mono, status, NULL, 0);
    }
    for (int i = 0; i < CTL_SESSIONS; i++) {
        ctl_session_t *s = r->sess.s[i];
        if (!s || !s->enroll) continue;
        s->enroll_result = status;
        s->enroll_over = true;
        s->die_at = mono + CTL_UNCONFIRMED_TTL;                          /* long enough for the answer to arrive */
    }
    ctl_reasm_drop(&r->reasm, r->win.keys.eid, UINT64_MAX);
    ctl_sig_free(&r->win.key);
    OPENSSL_cleanse(&r->win, sizeof(r->win));
}

/* S9 for EN1: opens sealed_E1, then params, name, the key rules, the signature, and what the window says about the key.  A late one never binds the
 * window, but a second valid key closes it whatever its timestamp: who enrolled first may have used one ahead of the clock. */
static bool en1_genuine(ctl_resp_t *r, hs_in_t *h) {
    ctl_window_enroll_t *w = &r->win;
    uint8_t ctx[CTL_HASH_LEN], key[CTL_KEY_LEN], iv[CTL_IV_LEN];
    char name[CTL_NAME_LEN];
    ctl_sigkey_t k;
    bool ok = ctl_en1_ctx(r->c, h->hdr, h->body, ctx) == CTL_OK && ctl_sealed_key(r->c, w->keys.prk_e, CTL_EN1, ctx, key, iv) == CTL_OK
              && ctl_open(r->c, key, iv, h->hdr, CTL_HDR_LEN, h->body + CTL_OFF_REST, CTL_EN1_SEALED_LEN, h->plain) == CTL_OK;
    OPENSSL_cleanse(key, sizeof(key));
    if (!ok || ctl_params_get(h->plain, false, &h->params_i) != CTL_OK || ctl_name_get(h->plain + CTL_E1_OFF_NAME, name) != CTL_OK) return false;
    if (ctl_sig_from_pub(r->c, h->plain + CTL_E1_OFF_PK, &k) != CTL_OK) return false;
    h->sig_i = h->plain + CTL_E1_OFF_SIG;
    if (ctl_e1(r->c, h->hdr, r->server[0].h, h->body, h->plain, h->th1) != CTL_OK || ctl_verify(r->c, &k, h->th1, CTL_CTX_EN1, h->sig_i) != CTL_OK) {
        ctl_sig_free(&k);
        return false;
    }
    const char *const refused = key_refused(r, k.h);
    if (refused) {                                                       /* said here, where root waits for this client, and to nobody else */
        if (!w->refused) {
            char t[200];
            snprintf(t, sizeof(t), "enrollment: a client has the right code, but its key %s: it gets no answer.  It needs a new key", refused);
            say(r, CTL_LOG_NOTICE, t, NULL);
        }
        w->refused = refused;
        ctl_sig_free(&k);
        return false;
    }
    const bool wrong = (w->expect && memcmp(k.h, w->fpr, CTL_FPR_LEN) != 0) || (w->expect_key && memcmp(k.h, w->h_pk, CTL_HASH_LEN) != 0);
    if (wrong || (w->bound && memcmp(k.h, w->key.h, CTL_HASH_LEN) != 0)) {
        say(r, CTL_LOG_CRIT, wrong ? "enrollment: the key is not the one that was announced; the window is closed" : "enrollment: a second key used the same code; the window is closed and nothing is enrolled", NULL);
        ctl_sig_free(&k);
        window_close(r, h->now.mono, CTL_ST_DENIED);                     /* and 0 bytes to whoever sent this */
        return false;
    }
    if (w->bound || h->late) {
        ctl_sig_free(&k);
        return true;
    }
    w->key = k;
    memcpy(w->suggested, name, sizeof(name));
    if (ctl_rand(w->locator, CTL_LOCATOR_LEN) != CTL_OK) {
        ctl_sig_free(&w->key);
        return false;
    }
    w->bound = true;
    return true;
}

static uint32_t new_index(const ctl_resp_t *r) {                         /* random, not 0, unique among the live sessions (5.6) */
    uint8_t p[4];
    for (int i = 0; i < 100; i++) {
        if (!fresh_index(p)) return 0;
        if (ctl_get32(p) && !ctl_sesstab_find(&r->sess, ctl_get32(p))) return ctl_get32(p);
    }
    return 0;
}

/* S11 to S13: the body of HS2 or EN2 and the traffic keys.  CTL_ERR for a bad ek_I or x_I. */
static int answer_make(ctl_resp_t *r, const hs_in_t *h, const ctl_params_t *mine, uint8_t *body, ctl_traffic_t *t) {
    const uint8_t type = h->enroll ? CTL_EN2 : CTL_HS2;
    const size_t off = h->enroll ? CTL_E2_OFF_SIG : HS2_OFF_SIG, plain_len = off + CTL_SIG_LEN;
    uint8_t kpq[CTL_KPQ_LEN], kec[CTL_KEC_LEN], prk[CTL_HASH_LEN], th2[CTL_HASH_LEN], th3[CTL_HASH_LEN], th4[CTL_HASH_LEN];
    uint8_t key[CTL_KEY_LEN], iv[CTL_IV_LEN], hdr[CTL_HDR_LEN], plain[PLAIN_MAX];
    EVP_PKEY *ec = NULL;
    ctl_hdr(hdr, type, h->ts, h->locator, h->hs_id);
    int rc = ctl_rand_reseed();                                          /* 6.7: a restored snapshot must not repeat the last randomness */
    if (rc == CTL_OK) rc = ctl_p384_gen(r->c, &ec, body + CTL_OFF_X);
    if (rc == CTL_OK) rc = ctl_p384_derive(r->c, ec, h->body + CTL_OFF_X, CTL_X_LEN, kec);
    if (rc == CTL_OK) rc = ctl_kem_encap(r->c, h->body, body, kpq);
    EVP_PKEY_free(ec);
    if (rc == CTL_OK) rc = ctl_th2(r->c, h->th1, h->sig_i, hdr, body, th2);
    if (rc == CTL_OK) rc = ctl_prk(r->c, h->enroll ? r->win.keys.en_salt : NULL, kpq, kec, prk);
    if (rc == CTL_OK) rc = ctl_sealed_key(r->c, prk, type, th2, key, iv);
    if (rc == CTL_OK) {
        ctl_params_put(plain, mine);
        if (h->enroll) {
            memcpy(plain + CTL_E2_OFF_LOC, r->win.locator, CTL_LOCATOR_LEN);
            memcpy(plain + CTL_E2_OFF_PK, r->server[0].pk, CTL_PK_LEN);
            rc = ctl_name_put(plain + CTL_E2_OFF_NAME, r->name);
        }
    }
    if (rc == CTL_OK) rc = ctl_th_next(r->c, th2, plain, off, th3);
    if (rc == CTL_OK) rc = ctl_sign(r->c, &r->server[h->server], th3, h->enroll ? CTL_CTX_EN2 : CTL_CTX_HS2, plain + off);
    if (rc == CTL_OK) rc = ctl_seal(r->c, key, iv, hdr, sizeof(hdr), plain, plain_len, body + CTL_OFF_REST);
    if (rc == CTL_OK) rc = ctl_th_next(r->c, th2, body + CTL_OFF_REST, plain_len + CTL_AEAD_TAG, th4);
    if (rc == CTL_OK) rc = ctl_traffic_keys(r->c, prk, th4, t);
    OPENSSL_cleanse(kpq, sizeof(kpq));
    OPENSSL_cleanse(kec, sizeof(kec));
    OPENSSL_cleanse(prk, sizeof(prk));
    OPENSSL_cleanse(key, sizeof(key));
    return rc;
}

/* S10 to S15 */
static void answer(ctl_resp_t *r, hs_in_t *h) {
    const uint64_t mono = h->now.mono;
    ctl_loc_t *l = h->enroll ? NULL : &r->loc[h->loc];
    int replaces;
    if (l) ctl_replay_note(&r->replay, l->replay, h->ts);
    else r->win.last_ts = h->ts;
    if (l) ctl_reasm_drop(&r->reasm, h->locator, h->ts);                 /* an older EN1 still counts: it can carry a second key (9.3) */
    if (!ctl_budget_handshake(&r->budget, l ? &r->peer[h->peer].budget : NULL, mono)) {
        drop(r, CTL_D_LIMIT, mono);
        return;
    }
    const int place = ctl_sesstab_plan(&r->sess, h->peer, &replaces);
    const uint32_t index = new_index(r);
    if (place < 0 || !index) {
        if (minute(&r->full_logged, mono)) say(r, CTL_LOG_WARNING, "the session table is full, a handshake was dropped", NULL);
        drop(r, CTL_D_LIMIT, mono);
        return;
    }
    ctl_params_t mine;
    ctl_traffic_t t;
    uint8_t body[CTL_BODY_MAX];
    ctl_params_default(&mine, true, index);
    /* memory and credit come first: without them nothing expensive runs, and the session that this one replaces stays */
    ctl_session_t *s = malloc(sizeof(*s));
    if (!s || ctl_session_init(s, false, h->peer, &r->pool, NULL, &mine, &h->params_i, mono, 0, r->granularity) != CTL_OK) {
        free(s);
        drop(r, CTL_D_LIMIT, mono);
        return;
    }
    if (answer_make(r, h, &mine, body, &t) != CTL_OK) {
        ctl_session_free(s);
        free(s);
        drop(r, CTL_D_SHARE, mono);
        return;
    }
    if (l && ctl_replay_persist(&r->replay, l->replay) != CTL_OK) {      /* S14: without the record there is no answer */
        if (minute(&r->storage_logged, mono)) say(r, CTL_LOG_ERROR, "the replay file cannot be written; no handshake is answered", NULL);
        OPENSSL_cleanse(&t, sizeof(t));
        ctl_session_free(s);
        free(s);
        drop(r, CTL_D_STORAGE, mono);
        return;
    }
    ctl_session_keys(s, &t);
    OPENSSL_cleanse(&t, sizeof(t));
    s->enroll = h->enroll;
    s->locator = h->loc;
    s->remote = *h->src;
    s->local = *h->dst;
    ctl_rpc_attach(&r->rpc, s);
    ctl_sesstab_put(&r->sess, place, replaces, s);
    r->handshakes++;
    if (l) l->met = h->now.wall;
    const uint8_t type = h->enroll ? CTL_EN2 : CTL_HS2;
    const uint8_t *ftk = h->enroll ? r->win.keys.ftk.r2i : l->ftk.r2i;
    for (unsigned k = 0; k < ctl_frag_count(type); k++) {
        uint8_t d[CTL_DGRAM_MAX];
        size_t n;
        if (seal_datagram(r->c, ftk, d, type, k, h->ts, h->locator, h->hs_id, body, &n) == CTL_OK) r->cb.send(r->cb.arg, h->src, h->dst, d, n);
    }
}

/* a datagram whose time is far off is mostly a wrong clock: say so, rarely (7.2) */
static void clock_hint(ctl_resp_t *r, ctl_loc_t *l, const uint8_t *d, const ctl_frag_t *f, ctl_now_t now) {
    if (ctl_replay_in_window(f->timestamp, now.wall) || !ctl_budget_clock_check(&r->budget, now.mono) || !ctl_tag_ok(r->c, l->ftk.i2r, d, f->signed_len)) return;
    ctl_peer_t *p = &r->peer[l->peer];
    if (!ctl_budget_clock_log(&p->budget, now.mono)) return;
    char t[160];
    const uint64_t diff = f->timestamp > now.wall ? f->timestamp - now.wall : now.wall - f->timestamp;
    snprintf(t, sizeof(t), ": handshake refused, its clock seems to differ by %llu s (possibly unverified: an old datagram sent again looks the same)", (unsigned long long)(diff / CTL_SEC));
    say(r, CTL_LOG_WARNING, t, p->name);
}

static void handshake(ctl_resp_t *r, ctl_now_t now, const ctl_addr_t *src, const ctl_addr_t *dst, const uint8_t *d, size_t len) {
    ctl_frag_t f;
    if (ctl_frag_parse(d, len, &f) != CTL_OK || (f.type != CTL_HS1 && f.type != CTL_EN1)) {                 /* S1 */
        drop(r, CTL_D_FORMAT, now.mono);
        return;
    }
    const bool enroll = f.type == CTL_EN1;
    ctl_window_enroll_t *w = &r->win;
    const int loc = enroll ? -1 : loc_find(r, f.locator);
    if (enroll ? !w->open || memcmp(w->keys.eid, f.locator, CTL_LOCATOR_LEN) != 0 : loc < 0) {              /* S2 */
        drop(r, CTL_D_LOCATOR, now.mono);
        return;
    }
    if (r->cb.allowed && !r->cb.allowed(r->cb.arg, src)) {                                                  /* S3 */
        drop(r, CTL_D_ADDRESS, now.mono);
        return;
    }
    ctl_loc_t *l = enroll ? NULL : &r->loc[loc];
    if (l ? !ctl_replay_ok(&r->replay, l->replay, f.timestamp, now) : !ctl_replay_in_window(f.timestamp, now.wall)) {               /* S4 */
        if (l) clock_hint(r, l, d, &f, now);
        drop(r, CTL_D_TIME, now.mono);
        return;
    }
    ctl_loc_budget_t *b = l ? &l->budget : &w->budget;
    if (!ctl_budget_tag(&r->budget, b, src, now.mono)) {                                                    /* S5 */
        drop(r, CTL_D_BUDGET, now.mono);
        return;
    }
    if (!ctl_tag_ok(r->c, l ? l->ftk.i2r : w->keys.ftk.i2r, d, f.signed_len)) {
        drop(r, CTL_D_TAG, now.mono);
        return;
    }
    const uint8_t *msg;
    const int got = ctl_reasm_add(&r->reasm, now.mono, src, dst, &f, &msg);                                 /* S6 */
    if (got < 0) drop(r, CTL_D_SLOT, now.mono);
    if (got != 1) return;
    uint8_t plain[CTL_E1_PLAIN_LEN];                                     /* not cleared, and not before a whole message is here: a flood does not pay for it */
    hs_in_t h = { .now = now, .src = src, .dst = dst, .enroll = enroll, .late = enroll && f.timestamp <= w->last_ts, .ts = f.timestamp, .body = msg, .loc = loc,
                  .peer = CTL_PEER_ENROLL, .plain = plain };
    const bool body_ok = h.enroll ? ctl_is_zero(h.body + CTL_EN1_OFF_PAD, CTL_EN1_LEN - CTL_EN1_OFF_PAD)
                                  : ctl_is_zero(h.body + CTL_HS1_OFF_PAD, CTL_HS1_LEN - CTL_HS1_OFF_PAD) && ctl_params_get(h.body + CTL_OFF_REST, false, &h.params_i) == CTL_OK;
    if (!body_ok) {                                                                                         /* S7 */
        drop(r, CTL_D_BODY, now.mono);
        return;
    }
    if (!ctl_budget_verify(&r->budget, b, src, now.mono)) {                                                 /* S8 */
        if (minute(&r->verify_logged, now.mono)) say(r, CTL_LOG_WARNING, l ? ": more handshakes come than its budget allows; what is above that is dropped before the signature is checked" : "more handshakes come for the enrollment window than its budget allows; what is above that is dropped before the signature is checked", l ? r->peer[l->peer].name : NULL);
        drop(r, CTL_D_VERIFY_BUDGET, now.mono);
        return;
    }
    if (l) {
        h.peer = l->peer;
        h.server = l->server;
    }
    memcpy(h.locator, f.locator, CTL_LOCATOR_LEN);
    memcpy(h.hs_id, f.hs_id, CTL_HSID_LEN);
    ctl_hdr(h.hdr, f.type, h.ts, h.locator, h.hs_id);
    if (!(h.enroll ? en1_genuine(r, &h) : hs1_genuine(r, &h))) {                                            /* S9 */
        drop(r, CTL_D_SIGNATURE, now.mono);
        return;
    }
    if (h.late) {                                                        /* the same key again: a replay, or a copy that came twice */
        drop(r, CTL_D_TIME, now.mono);
        return;
    }
    if (h.enroll) w->from = *src;
    answer(r, &h);
}

/* === responder: sessions ============================================================================================================================ */

static uint32_t rights_of(const ctl_resp_t *r, const ctl_session_t *s) { return s->enroll ? 0 : r->peer[s->peer].rights & r->ceiling; }

static void flush(ctl_resp_t *r, ctl_session_t *s, uint64_t mono) {
    uint8_t d[CTL_DGRAM_MAX];
    size_t n;
    for (int i = 0; i < CTL_GOV_BATCH && (!r->cb.may_send || r->cb.may_send(r->cb.arg)) && (n = ctl_session_tx(r->c, s, mono, d)) > 0; i++) r->cb.send(r->cb.arg, &s->remote, &s->local, d, n);
}

/* v1 has no object type (13.1) */
static void refuse_bulk(ctl_session_t *s) {
    for (int i = 0; i < CTL_STREAMS; i++) {
        ctl_stream_t *st = &s->conn.st[i];
        if (!st->used || !ctl_stream_is_bulk(st->id) || st->discard || st->reset || st->tx_fin) continue;
        ctl_stream_reset(&s->conn, st, s->enroll ? CTL_ST_DENIED : CTL_ST_NOT_FOUND);
        ctl_stream_stop(&s->conn, st, s->enroll ? CTL_ST_DENIED : CTL_ST_NOT_FOUND);
    }
}

/* the first session with a PENDING key makes it ACTIVE; the old key, its locator and its sessions go (10.1 step 3).  false: `peers` could
 * not be written, and nothing has changed. */
static bool key_activate(ctl_resp_t *r, ctl_session_t *s) {
    const ctl_loc_t *l = &r->loc[s->locator];
    ctl_peer_t *p = &r->peer[l->peer];
    const uint8_t k = l->key, o = k ^ 1;
    if (p->state[k] != CTL_KEY_PENDING) return true;
    const int old = loc_of(r, l->peer, o, -1);
    p->state[k] = CTL_KEY_ACTIVE;
    if (old >= 0 ? loc_retire(r, old, true, NULL) != CTL_OK : peers_save(r) != CTL_OK) {
        p->state[k] = CTL_KEY_PENDING;
        say(r, CTL_LOG_ERROR, ": the new key was used but could not be stored", p->name);
        return false;
    }
    say(r, CTL_LOG_NOTICE, ": the new key is active, the old one is deleted", p->name);
    return true;
}

static void sess_drop(ctl_resp_t *r, const ctl_session_t *s) {
    for (int i = 0; i < CTL_SESSIONS; i++) if (r->sess.s[i] == s) ctl_sesstab_drop(&r->sess, i);
}

static void serve(ctl_resp_t *r, ctl_session_t *s, ctl_now_t now) {
    static const ctl_rate_t ENROLL_RATE = { 50, CTL_SEC, 100 };
    ctl_peer_budget_t none;
    if (s->enroll) ctl_bucket_fill(&none.rpc, ENROLL_RATE, now.mono);
    ctl_rpc_serve(&r->rpc, s, s->enroll ? &none : &r->peer[s->peer].budget, rights_of(r, s), now);
    if (r->cb.bulk && !s->enroll) r->cb.bulk(r->cb.arg, s, now);
    else refuse_bulk(s);
}

static void data(ctl_resp_t *r, ctl_now_t now, const ctl_addr_t *src, const uint8_t *d, size_t len) {
    uint32_t index;
    uint64_t pn;
    ctl_session_t *s = ctl_data_hdr_get(d, len, &index, &pn) == CTL_OK ? ctl_sesstab_find(&r->sess, index) : NULL;
    const ctl_rx_t got = s ? ctl_session_rx(r->c, s, now.mono, src, d, len) : CTL_RX_DROP;
    if (got == CTL_RX_DROP) {
        drop(r, CTL_D_DATA, now.mono);
        return;
    }
    if (got == CTL_RX_END) {
        flush(r, s, now.mono);
        sess_drop(r, s);
        return;
    }
    if (got == CTL_RX_CONFIRMED) {
        ctl_sesstab_confirmed(&r->sess, s);
        if (s->locator >= 0) {
            r->loc[s->locator].budget.good = *src;
            if (!key_activate(r, s)) {
                sess_drop(r, s);
                return;
            }
        }
    }
    serve(r, s, now);
    ctl_rpc_tick(&r->rpc, now);
    flush(r, s, now.mono);
}

static void clock_step(ctl_resp_t *r, int step) {
    if (step == CTL_CLOCK_BEHIND) say(r, CTL_LOG_WARNING, "the wall clock went back by more than 5 s; peers are refused until it is right", NULL);
    if (step != CTL_CLOCK_AHEAD) return;
    /* it can be a restored snapshot, in which another machine goes on with the same packet numbers (6.7) */
    if (ctl_sesstab_drop_all(&r->sess, -1, -1, NULL)) say(r, CTL_LOG_WARNING, "the wall clock went ahead by more than 5 s; all sessions were discarded", NULL);
}

void ctl_resp_datagram(ctl_resp_t *r, ctl_now_t now, const ctl_addr_t *src, const ctl_addr_t *dst, const uint8_t *d, size_t len) {
    clock_step(r, ctl_replay_tick(&r->replay, now));
    if (r->win.open && now.mono >= r->win.until) window_close(r, now.mono, CTL_ST_DENIED);
    if (len > 0 && d[0] == CTL_DATA) data(r, now, src, d, len);
    else handshake(r, now, src, dst, d, len);
}

/* PENDING keys end after 7 days; the old key stays (10.1 step 4) */
static void expire_pending(ctl_resp_t *r, ctl_now_t now) {
    if (now.mono < r->next_expiry) return;
    r->next_expiry = now.mono + 60 * CTL_SEC;
    for (unsigned i = 0; i < CTL_PEERS; i++) {
        ctl_peer_t *p = &r->peer[i];
        for (uint8_t k = 0; p->used && k < 2; k++) {
            if (p->state[k] != CTL_KEY_PENDING || now.wall < p->since[k] || now.wall - p->since[k] < CTL_PENDING_TTL) continue;
            const int l = loc_of(r, i, k, -1);
            if (l >= 0 && loc_retire(r, l, true, NULL) == CTL_OK) say(r, CTL_LOG_NOTICE, ": the new key was not used within 7 days and is deleted", p->name);
        }
    }
}

uint64_t ctl_resp_tick(ctl_resp_t *r, ctl_now_t now) {
    uint64_t next = now.mono + CTL_SEC;                                  /* the clock is looked at once per second */
    clock_step(r, ctl_replay_tick(&r->replay, now));
    if (r->win.open && now.mono >= r->win.until) {
        say(r, CTL_LOG_NOTICE, "enrollment: the window has ended", NULL);
        window_close(r, now.mono, CTL_ST_DENIED);
    }
    expire_pending(r, now);
    for (int i = 0; i < CTL_SESSIONS; i++) {
        ctl_session_t *s = r->sess.s[i];
        if (!s) continue;
        ctl_conn_tick(&s->conn, now.mono);
        if (ctl_session_expired(s, now.mono)) ctl_sesstab_drop(&r->sess, i);
        else serve(r, s, now);
    }
    ctl_rpc_tick(&r->rpc, now);
    for (int i = 0; i < CTL_SESSIONS; i++) {
        ctl_session_t *s = r->sess.s[i];
        if (!s) continue;
        flush(r, s, now.mono);
        const uint64_t t = s->state == CTL_S_CONFIRMED ? ctl_conn_deadline(&s->conn, now.mono) : UINT64_MAX;
        if (t < next) next = t;
    }
    return next > now.mono ? next : now.mono + CTL_MSEC;
}

/* === responder: operations that belong to the protocol itself =========================================================================================== */

/* the locator for the peer's ACTIVE key and NEXT: chosen once per peer, and durable before it is sent (10.2 step 2) */
static int next_locator(ctl_resp_t *r, unsigned peer, uint8_t key, uint64_t mono) {
    const int have = loc_of(r, peer, key, 1);
    if (have >= 0) return have;
    uint8_t locator[CTL_LOCATOR_LEN];
    if (ctl_rand(locator, sizeof(locator)) != CTL_OK) return -1;
    const int rec = ctl_replay_create(&r->replay, locator);
    if (rec < 0) return -1;
    const int l = loc_add(r, peer, key, 1, locator, rec, mono);
    if (l >= 0 && peers_save(r) == CTL_OK) return l;
    if (l >= 0) loc_drop(r, l, NULL);
    else ctl_replay_release(&r->replay, rec);
    return -1;
}

/* NEXT_KEY, signed once per session */
static void next_key_make(ctl_resp_t *r, ctl_session_t *s, uint64_t mono) {
    const size_t cap = CTL_ROTATE_TLVS + CTL_TLV_HDR + CTL_LOCATOR_LEN;
    const uint8_t key = r->loc[s->locator].key;
    uint8_t m[CTL_HASH_LEN], sig[2][CTL_SIG_LEN];
    size_t o = 0;
    const int l = next_locator(r, s->peer, key, mono);
    if (l < 0 || !ctl_budget_next_key(&r->budget, mono)) return;         /* a later HELLO tries again */
    if (ctl_rot_m(r->c, s->exp, CTL_ROLE_SERVER, r->server[0].h, r->server[1].h, r->peer[s->peer].key[key].h, m) != CTL_OK
        || ctl_sign(r->c, &r->server[0], m, CTL_CTX_ROT_OLD, sig[0]) != CTL_OK || ctl_sign(r->c, &r->server[1], m, CTL_CTX_ROT_NEW, sig[1]) != CTL_OK) return;
    uint8_t *b = malloc(cap);
    if (!b) return;
    ctl_tlv_put(b, cap, &o, CTL_T_NEW_PUBKEY, r->server[1].pk, CTL_PK_LEN);
    ctl_tlv_put(b, cap, &o, CTL_T_NEW_LOCATOR, r->loc[l].locator, CTL_LOCATOR_LEN);
    ctl_tlv_put(b, cap, &o, CTL_T_SIG_OLD, sig[0], CTL_SIG_LEN);
    ctl_tlv_put(b, cap, &o, CTL_T_SIG_NEW, sig[1], CTL_SIG_LEN);
    s->next_key = b;
    s->next_key_len = o;
}

static void op_hello(ctl_resp_t *r, ctl_call_t *k, ctl_now_t now) {
    ctl_session_t *s = k->s;
    const ctl_peer_t *p = &r->peer[s->peer];
    uint8_t b[16 * 1024 - CTL_ENV_LEN], u[8];
    char rights[128] = "";
    size_t o = 0, n = 0;
    if (r->have_next && !p->next_acked && !s->next_key && r->loc[s->locator].server == 0) next_key_make(r, s, now.mono);
    for (uint32_t bit = 1; ctl_right_name(bit); bit <<= 1) {
        if (rights_of(r, s) & bit) n += (size_t)snprintf(rights + n, sizeof(rights) - n, "%s%s", n ? "," : "", ctl_right_name(bit));
    }
    ctl_tlv_put(b, sizeof(b), &o, CTL_T_INSTANCE_ID, r->rpc.instance, sizeof(r->rpc.instance));
    ctl_put64(u, CTL_RPC_VERSION);
    ctl_tlv_put_named(b, sizeof(b), &o, CTL_T_NAMED_U64, "rpc-version", u, 8);
    ctl_put64(u, now.wall);
    ctl_tlv_put_named(b, sizeof(b), &o, CTL_T_NAMED_U64, "server-time-us", u, 8);
    ctl_tlv_put_named(b, sizeof(b), &o, CTL_T_NAMED_TEXT, "server-name", r->name, strlen(r->name));
    ctl_tlv_put_named(b, sizeof(b), &o, CTL_T_NAMED_TEXT, "peer-name", p->name, strlen(p->name));
    ctl_tlv_put_named(b, sizeof(b), &o, CTL_T_NAMED_TEXT, "rights", rights, n);
    if (s->next_key && r->have_next && !p->next_acked) {
        memcpy(b + o, s->next_key, s->next_key_len);
        o += s->next_key_len;
    }
    ctl_rpc_finish(&r->rpc, k, now.mono, CTL_ST_OK, b, o);
}

/* KEY_ROTATE (10.1), with the order of writes of 14.5.  *locator is the answer. */
static uint16_t op_rotate(ctl_resp_t *r, ctl_session_t *s, ctl_now_t now, const uint8_t *body, size_t len, uint8_t locator[CTL_LOCATOR_LEN]) {
    ctl_peer_t *p = &r->peer[s->peer];
    const ctl_loc_t *l = &r->loc[s->locator];
    const uint8_t cur = l->key, other = cur ^ 1;
    ctl_sigkey_t k;
    if (r->have_next || !ctl_budget_rotate(&p->budget, now.mono)) return CTL_ST_BUSY;
    if (rotation_check(r->c, s->exp, CTL_ROLE_PEER, &p->key[cur], r->server[l->server].h, body, len, &k) != CTL_OK) return CTL_ST_BAD_REQUEST;
    const bool again = p->state[other] == CTL_KEY_PENDING && memcmp(k.h, p->key[other].h, CTL_HASH_LEN) == 0;
    const bool enrolling = r->win.open && r->win.bound && memcmp(k.h, r->win.key.h, CTL_HASH_LEN) == 0;       /* about to be another peer's */
    if (enrolling || (!again && key_refused(r, k.h))) {
        ctl_sig_free(&k);
        return CTL_ST_PRECONDITION;
    }
    const int old = p->state[other] ? loc_of(r, s->peer, other, -1) : -1;
    int rec = -1;
    if ((old >= 0 && loc_retire(r, old, true, NULL) != CTL_OK) || ctl_rand(locator, CTL_LOCATOR_LEN) != CTL_OK || (rec = ctl_replay_create(&r->replay, locator)) < 0) {
        ctl_sig_free(&k);
        return CTL_ST_FAILED;
    }
    p->key[other] = k;
    p->state[other] = CTL_KEY_PENDING;
    p->since[other] = now.wall;
    const int n = loc_add(r, s->peer, other, 0, locator, rec, now.mono);
    if (n >= 0 && peers_save(r) == CTL_OK) {
        say(r, CTL_LOG_NOTICE, ": a new key was stored; it becomes active when it is used", p->name);
        return CTL_ST_OK;
    }
    if (n >= 0) loc_drop(r, n, NULL);
    else ctl_replay_release(&r->replay, rec);
    p->state[other] = CTL_KEY_NONE;
    ctl_sig_free(&p->key[other]);
    return CTL_ST_FAILED;
}

static uint16_t op_next_ack(ctl_resp_t *r, unsigned peer) {
    ctl_peer_t *p = &r->peer[peer];
    if (!r->have_next || loc_of(r, peer, -1, 1) < 0) return CTL_ST_PRECONDITION;
    const bool was = p->next_acked;
    p->next_acked = true;
    if (was || peers_save(r) == CTL_OK) return CTL_ST_OK;
    p->next_acked = false;
    return CTL_ST_FAILED;
}

static void unsaved_drop(ctl_resp_t *r, unsigned k) {
    memmove(r->unsaved_peer + k, r->unsaved_peer + k + 1, (r->nunsaved - k - 1) * sizeof(r->unsaved_peer[0]));
    r->nunsaved--;
}

/* the PENDING peer becomes a real one: record, `peers`, memory (9.2 step 8) */
static int window_approve(ctl_resp_t *r, ctl_now_t now) {
    ctl_window_enroll_t *w = &r->win;
    char t[200], fpr[CTL_FPR_TEXT];
    if (key_refused(r, w->key.h)) {                                      /* S9 looked at this when EN1 came, which may be minutes ago */
        say(r, CTL_LOG_WARNING, "enrollment: the key belongs to a peer or was revoked meanwhile; the window is closed", NULL);
        window_close(r, now.mono, CTL_ST_DENIED);
        return CTL_ERR;
    }
    const int i = peer_place(r), rec = i < 0 ? -1 : ctl_replay_create(&r->replay, w->locator);
    if (rec < 0) return CTL_ERR_IO;
    ctl_peer_t *p = &r->peer[i];
    p->used = true;
    memcpy(p->name, w->name, sizeof(p->name));
    p->rights = w->rights;
    p->state[0] = CTL_KEY_ACTIVE;
    p->key[0] = w->key;
    ctl_peer_budget_init(&p->budget, now.mono);
    const int l = loc_add(r, (unsigned)i, 0, 0, w->locator, rec, now.mono);
    if (l < 0 || peers_save(r) != CTL_OK) {
        if (l >= 0) loc_drop(r, l, NULL);
        else ctl_replay_release(&r->replay, rec);
        memset(&p->key[0], 0, sizeof(p->key[0]));                        /* the window still owns it */
        peer_clear(r, (unsigned)i);
        say(r, CTL_LOG_ERROR, "enrollment: the peer could not be stored", NULL);
        return CTL_ERR_IO;
    }
    memset(&w->key, 0, sizeof(w->key));
    /* The name is another peer's from now on: what is noted about the last one (it is stored by now) would answer for this one after it has gone */
    for (unsigned k = 0; k < r->nunsaved;) {
        if (strcmp(r->unsaved_peer[k].name, p->name) == 0) unsaved_drop(r, k);
        else k++;
    }
    ctl_fpr_text(p->key[0].h, fpr);
    snprintf(t, sizeof(t), " enrolled and approved, key fingerprint %s", fpr);
    say(r, CTL_LOG_NOTICE, t, p->name);
    window_close(r, now.mono, CTL_ST_OK);
    return CTL_OK;
}

static void op_enroll_confirm(ctl_resp_t *r, ctl_call_t *k, ctl_now_t now) {
    const ctl_session_t *s = k->s;
    if (s->enroll_over || !r->win.open) {                                /* asked again after the decision */
        ctl_rpc_finish(&r->rpc, k, now.mono, s->enroll_over ? s->enroll_result : CTL_ST_DENIED, NULL, 0);
        return;
    }
    r->win.confirmed = true;
    if (r->win.expect || r->win.expect_key) {                            /* the key was compared with the announced one in S9 (9.4) */
        if (window_approve(r, now) != CTL_OK) window_close(r, now.mono, CTL_ST_FAILED);
        return;                                                          /* window_close() has answered every waiting call, this one too */
    }
    ctl_rpc_progress(&r->rpc, k, now.mono);
}

static void resp_exec(void *arg, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    ctl_resp_t *r = arg;
    uint8_t locator[CTL_LOCATOR_LEN], tlv[CTL_TLV_HDR + CTL_LOCATOR_LEN];
    size_t o = 0;
    uint16_t st;
    switch (k->op->op) {
    case CTL_OP_HELLO: op_hello(r, k, now); return;
    case CTL_OP_ENROLL_CONFIRM: op_enroll_confirm(r, k, now); return;
    case CTL_OP_KEY_ROTATE:
        st = op_rotate(r, k->s, now, body, len, locator);
        if (st == CTL_ST_OK) ctl_tlv_put(tlv, sizeof(tlv), &o, CTL_T_NEW_LOCATOR, locator, sizeof(locator));
        ctl_rpc_finish(&r->rpc, k, now.mono, st, tlv, o);
        return;
    case CTL_OP_KEY_NEXT_ACK: ctl_rpc_finish(&r->rpc, k, now.mono, op_next_ack(r, k->peer), NULL, 0); return;
    default:
        if (r->cb.exec) r->cb.exec(r->cb.arg, k, now, body, len);
        else ctl_rpc_finish(&r->rpc, k, now.mono, CTL_ST_BACKEND_DOWN, NULL, 0);
    }
}

/* === responder: what root asks for =========================================================================================================================== */

int ctl_resp_enroll(ctl_resp_t *r, ctl_now_t now, const char *name, uint32_t rights, unsigned minutes, const uint8_t *expect_fpr, const uint8_t *expect_pk, char code[CTL_CODE_TEXT]) {
    ctl_window_enroll_t *w = &r->win;
    uint8_t secret[CTL_CODE_SECRET];
    if (w->open && now.mono < w->until) return CTL_ERR_BUSY;
    window_close(r, now.mono, CTL_ST_DENIED);
    if (!ctl_name_ok(name) || ctl_resp_find_peer(r, name) >= 0 || peer_place(r) < 0 || minutes < 1 || minutes > CTL_ENROLL_MINUTES || (rights & ~(uint32_t)CTL_R_ALL)) return CTL_ERR;
    memset(w, 0, sizeof(*w));
    bool ok = ctl_rand(secret, sizeof(secret)) == CTL_OK && ctl_enroll_keys(r->c, secret, &w->keys) == CTL_OK && ctl_code_put(r->c, secret, r->server[0].h, code) == CTL_OK;
    OPENSSL_cleanse(secret, sizeof(secret));
    if (ok && expect_pk) {
        w->expect_key = true;
        ok = ctl_hash1(r->c, expect_pk, CTL_PK_LEN, w->h_pk) == CTL_OK;
    }
    if (!ok) {
        OPENSSL_cleanse(w, sizeof(*w));
        OPENSSL_cleanse(code, CTL_CODE_TEXT);
        return CTL_ERR;
    }
    if (expect_fpr) {
        w->expect = true;
        memcpy(w->fpr, expect_fpr, CTL_FPR_LEN);
    }
    memcpy(w->name, name, strlen(name));
    w->rights = rights;
    w->until = now.mono + minutes * 60 * CTL_SEC;
    ctl_loc_budget_init(&w->budget, now.mono);
    w->open = true;
    return CTL_OK;
}

int ctl_resp_approve(ctl_resp_t *r, ctl_now_t now, const char *name, const uint8_t fpr[CTL_FPR_LEN]) {
    const ctl_window_enroll_t *w = &r->win;
    if (!w->open || !w->confirmed || now.mono >= w->until || strcmp(w->name, name) != 0 || memcmp(w->key.h, fpr, CTL_FPR_LEN) != 0) return CTL_ERR_NOT_FOUND;
    return window_approve(r, now);
}

int ctl_resp_cancel(ctl_resp_t *r, ctl_now_t now) {
    if (!r->win.open) return CTL_ERR_NOT_FOUND;
    say(r, CTL_LOG_NOTICE, "enrollment: rejected or cancelled", NULL);
    window_close(r, now.mono, CTL_ST_DENIED);
    return CTL_OK;
}

int ctl_resp_load_revoked(ctl_resp_t *r, const uint8_t h_pk[CTL_HASH_LEN]) {
    if (r->nrevoked == CTL_REVOKED_MAX) {                                /* a revocation never fails for want of room (10.3) */
        memmove(r->revoked[0], r->revoked[1], (CTL_REVOKED_MAX - 1) * sizeof(r->revoked[0]));
        memcpy(r->revoked[CTL_REVOKED_MAX - 1], h_pk, CTL_HASH_LEN);
        say(r, CTL_LOG_WARNING, "the list of revoked keys is full; the oldest one is forgotten, and that key could be enrolled again", NULL);
        return CTL_OK;
    }
    uint8_t (*n)[CTL_HASH_LEN] = realloc(r->revoked, (r->nrevoked + 1) * sizeof(*n));
    if (!n) return CTL_ERR;
    r->revoked = n;
    memcpy(n[r->nrevoked++], h_pk, CTL_HASH_LEN);
    return CTL_OK;
}

static void peer_locators_drop(ctl_resp_t *r, unsigned peer) {
    for (int i = 0; i < CTL_LOCATORS; i++) if (r->loc[i].used && r->loc[i].peer == peer) loc_drop(r, i, NULL);
}

static int peer_out(ctl_resp_t *r, const char *name, bool revoke) {
    const int i = ctl_resp_find_peer(r, name);
    if (i < 0) {                                                         /* once more, after the file could not be written */
        unsigned k = 0;
        while (k < r->nunsaved && (r->unsaved_peer[k].revoked != revoke || strcmp(r->unsaved_peer[k].name, name) != 0)) k++;
        const bool was = k < r->nunsaved;
        if (r->unsaved && peers_save(r) != CTL_OK) return was ? CTL_ERR_IO : CTL_ERR_NOT_FOUND;
        if (!was) return CTL_ERR_NOT_FOUND;
        unsaved_drop(r, k);
        return CTL_OK;
    }
    ctl_peer_t *p = &r->peer[i];
    int rc = CTL_OK;
    for (int k = 0; revoke && k < 2; k++) if (p->state[k] && ctl_resp_load_revoked(r, p->key[k].h) != CTL_OK) rc = CTL_ERR_IO;
    bool mine[CTL_LOCATORS];
    for (int l = 0; l < CTL_LOCATORS; l++) {                             /* `peers` is written first, without them (10.3 step 1) */
        mine[l] = r->loc[l].used && r->loc[l].peer == (unsigned)i;
        if (mine[l]) r->loc[l].used = false;
    }
    p->used = false;
    if (peers_save(r) != CTL_OK) {
        rc = CTL_ERR_IO;
        if (!r->unsaved) r->nunsaved = 0;                                /* (those of an earlier time are stored) */
        r->unsaved = true;
        if (r->nunsaved < CTL_UNSAVED) {
            r->unsaved_peer[r->nunsaved].revoked = revoke;
            memcpy(r->unsaved_peer[r->nunsaved++].name, p->name, CTL_NAME_LEN);
        }
    }
    p->used = true;
    for (int l = 0; l < CTL_LOCATORS; l++) if (mine[l]) r->loc[l].used = true;
    if (rc == CTL_OK) say(r, CTL_LOG_NOTICE, revoke ? " revoked" : " removed; its key is not revoked", p->name);
    else if (revoke) say(r, CTL_LOG_CRIT, " revoked in memory only: a restart would bring it back.  Correct the state directory and revoke it once more before that", p->name);
    else say(r, CTL_LOG_CRIT, " removed in memory only: a restart would bring it back.  Correct the state directory and remove it once more before that", p->name);
    peer_locators_drop(r, (unsigned)i);
    ctl_sesstab_drop_all(&r->sess, i, -1, NULL);
    peer_clear(r, (unsigned)i);
    return rc;
}

int ctl_resp_revoke(ctl_resp_t *r, const char *name) { return peer_out(r, name, true); }
int ctl_resp_remove(ctl_resp_t *r, const char *name) { return peer_out(r, name, false); }

unsigned ctl_resp_policy(ctl_resp_t *r, ctl_now_t now, uint32_t ceiling) {
    const uint32_t lost = r->ceiling & ~ceiling;
    unsigned n = 0;
    r->ceiling = ceiling;
    for (int i = 0; i < CTL_SESSIONS; i++) {
        ctl_session_t *s = r->sess.s[i];
        if (!s) continue;
        const bool here = !r->cb.allowed || r->cb.allowed(r->cb.arg, &s->remote);
        if (here && (s->enroll || !(r->peer[s->peer].rights & lost))) continue;
        if (here) {
            ctl_conn_close(&s->conn, CTL_CLOSE_SHUTDOWN);
            flush(r, s, now.mono);
        }
        ctl_sesstab_drop(&r->sess, i);
        n++;
    }
    return n;
}

static void server_state_clear(ctl_resp_t *r) {                          /* there is one server key, and nothing to confirm */
    for (int l = 0; l < CTL_LOCATORS; l++) r->loc[l].server = 0;
    for (int i = 0; i < CTL_PEERS; i++) r->peer[i].next_acked = false;
}

/* `peers` first, then server.key with NEXT.  After an earlier --finish the file can still say that the locators belong to NEXT and that the peers have
 * confirmed it (see below).  That is right for the key that has become the current one, and wrong as soon as there is another NEXT. */
int ctl_resp_rotate_server(ctl_resp_t *r, bool drop_pending) {
    if (r->have_next) return CTL_ERR;
    for (unsigned i = 0; i < CTL_PEERS; i++) {
        for (int k = 0; r->peer[i].used && k < 2; k++) {
            if (r->peer[i].state[k] != CTL_KEY_PENDING) continue;
            if (!drop_pending) return CTL_ERR_BUSY;
            const int l = loc_of(r, i, k, -1);
            if (l < 0 || loc_retire(r, l, true, NULL) != CTL_OK) return CTL_ERR_IO;
        }
    }
    int rc = ctl_rand(r->seed[1], CTL_SIGSEED_LEN);
    if (rc == CTL_OK) rc = ctl_sig_from_seed(r->c, r->seed[1], &r->server[1]);
    if (rc != CTL_OK) {
        OPENSSL_cleanse(r->seed[1], CTL_SIGSEED_LEN);
        return rc;
    }
    server_state_clear(r);
    if (peers_save(r) != CTL_OK || r->cb.save_server(r->cb.arg, r->seed[0], r->seed[1]) != CTL_OK) {
        ctl_sig_free(&r->server[1]);
        OPENSSL_cleanse(r->seed[1], CTL_SIGSEED_LEN);
        return CTL_ERR_IO;
    }
    r->have_next = true;
    return CTL_OK;
}

/* `peers` first, with the locators of NEXT only, then server.key.  A crash in between leaves both keys and the locators of NEXT, which work;
 * the command is repeated.  After server.key the file still calls these locators NEXT's.  The loader takes them as the current key's when there is no
 * NEXT, every later write of `peers` puts it right, and ctl_resp_rotate_server() writes it before there is a NEXT again; so no third write is needed. */
int ctl_resp_rotate_finish(ctl_resp_t *r, ctl_now_t now, bool force, unsigned *unconfirmed) {
    *unconfirmed = 0;
    if (r->win.open && now.mono < r->win.until) return CTL_ERR_BUSY;     /* the code and EN2 name the key that would go */
    window_close(r, now.mono, CTL_ST_DENIED);                            /* over, only no tick has come since */
    if (!r->have_next) return CTL_ERR_NOT_FOUND;
    for (int i = 0; i < CTL_PEERS; i++) *unconfirmed += r->peer[i].used && !r->peer[i].next_acked;
    if (*unconfirmed && !force) return CTL_ERR_LIMIT;
    bool gone[CTL_LOCATORS], out[CTL_PEERS];
    for (int i = 0; i < CTL_PEERS; i++) {
        out[i] = r->peer[i].used && !r->peer[i].next_acked;
        if (out[i]) r->peer[i].used = false;
    }
    for (int l = 0; l < CTL_LOCATORS; l++) {
        gone[l] = r->loc[l].used && (r->loc[l].server == 0 || out[r->loc[l].peer]);
        if (gone[l]) r->loc[l].used = false;
    }
    int rc = peers_save(r);
    for (int i = 0; i < CTL_PEERS; i++) if (out[i]) r->peer[i].used = true;
    for (int l = 0; l < CTL_LOCATORS; l++) if (gone[l]) r->loc[l].used = true;
    if (rc != CTL_OK) return CTL_ERR_IO;
    for (int l = 0; l < CTL_LOCATORS; l++) if (gone[l]) loc_drop(r, l, NULL);
    for (unsigned i = 0; i < CTL_PEERS; i++) {
        if (!out[i]) continue;
        say(r, CTL_LOG_WARNING, " had not confirmed the new server key and has to be enrolled again", r->peer[i].name);
        ctl_sesstab_drop_all(&r->sess, (int)i, -1, NULL);
        peer_clear(r, i);
    }
    if (r->cb.save_server(r->cb.arg, r->seed[1], NULL) != CTL_OK) return CTL_ERR_IO;
    ctl_sig_free(&r->server[0]);
    r->server[0] = r->server[1];
    memset(&r->server[1], 0, sizeof(r->server[1]));
    memcpy(r->seed[0], r->seed[1], CTL_SIGSEED_LEN);
    OPENSSL_cleanse(r->seed[1], CTL_SIGSEED_LEN);
    r->have_next = false;
    server_state_clear(r);
    return CTL_OK;
}

/* === responder: life ============================================================================================================================================ */

int ctl_resp_new(ctl_resp_t **out, ctl_crypto_t *c, const ctl_resp_cb_t *cb, const char *name, const uint8_t seed[CTL_SIGSEED_LEN], const uint8_t *next, uint64_t bulk_bits, uint64_t granularity, ctl_now_t now) {
    uint8_t rnd[40];
    *out = NULL;
    if (!ctl_crypto_has_pq(c)) return CTL_ERR_NO_PQ;
    if (!ctl_name_ok(name) || ctl_rand(rnd, sizeof(rnd)) != CTL_OK) return CTL_ERR;
    ctl_resp_t *r = calloc(1, sizeof(*r));
    if (!r) return CTL_ERR;
    r->c = c;
    r->cb = *cb;
    r->granularity = granularity;
    r->ceiling = CTL_R_ALL;
    r->sess.ended = cb->session_end;
    r->sess.arg = cb->arg;
    memcpy(r->name, name, strlen(name));
    const uint64_t bkey[2] = { ctl_get64(rnd), ctl_get64(rnd + 8) };
    ctl_budget_init(&r->budget, bkey, now.mono);
    ctl_reasm_init(&r->reasm, ctl_get64(rnd + 16));
    r->hash_key[0] = ctl_get64(rnd + 24);
    r->hash_key[1] = ctl_get64(rnd + 32);
    ctl_replay_init(&r->replay, c, now, cb->write_replay, cb->arg);
    ctl_pool_init(&r->pool, bulk_bits, now.mono);
    memcpy(r->seed[0], seed, CTL_SIGSEED_LEN);
    bool ok = ctl_rpc_init(&r->rpc, c, resp_exec, r) == CTL_OK && ctl_sig_from_seed(c, seed, &r->server[0]) == CTL_OK;
    if (ok && next) {
        memcpy(r->seed[1], next, CTL_SIGSEED_LEN);
        ok = ctl_sig_from_seed(c, next, &r->server[1]) == CTL_OK;
        r->have_next = ok;
    }
    if (!ok) {
        ctl_resp_free(r);
        return CTL_ERR;
    }
    *out = r;
    return CTL_OK;
}

void ctl_resp_free(ctl_resp_t *r) {
    if (!r) return;
    ctl_sesstab_drop_all(&r->sess, -1, -1, NULL);
    ctl_sig_free(&r->win.key);
    for (unsigned i = 0; i < CTL_PEERS; i++) peer_clear(r, i);
    ctl_rpc_free(&r->rpc);
    ctl_sig_free(&r->server[0]);
    ctl_sig_free(&r->server[1]);
    free(r->revoked);
    OPENSSL_cleanse(r, sizeof(*r));
    free(r);
}

int ctl_resp_load_peer(ctl_resp_t *r, const ctl_peer_load_t *in, ctl_now_t now) {
    const int i = peer_place(r);
    if (i < 0 || !ctl_name_ok(in->name) || ctl_resp_find_peer(r, in->name) >= 0) return CTL_ERR;
    ctl_peer_t *p = &r->peer[i];
    bool ok = in->key[0].state == CTL_KEY_ACTIVE || in->key[1].state == CTL_KEY_ACTIVE;
    for (int k = 0; ok && k < 2; k++) {
        if (!in->key[k].state) continue;
        ok = ctl_sig_from_pub(r->c, in->key[k].pk, &p->key[k]) == CTL_OK && !key_refused(r, p->key[k].h);
        p->state[k] = in->key[k].state;
        p->since[k] = in->key[k].since;
    }
    p->used = true;
    memcpy(p->name, in->name, strlen(in->name));
    p->rights = in->rights;
    p->next_acked = r->have_next && in->next_acked;                      /* without NEXT it speaks of a rotation that is over */
    ctl_peer_budget_init(&p->budget, now.mono);
    for (int l = 0; ok && l < CTL_LOCATORS_PER_PEER; l++) {
        if (!in->loc[l].used) continue;
        const uint8_t server = r->have_next ? in->loc[l].server : 0;     /* finish was interrupted after server.key: NEXT is the current key now */
        ok = in->loc[l].key < 2 && server < 2 && p->state[in->loc[l].key] && loc_find(r, in->loc[l].locator) < 0;
        ok = ok && loc_add(r, (unsigned)i, in->loc[l].key, server, in->loc[l].locator, -1, now.mono) >= 0;
    }
    if (ok) return i;
    peer_locators_drop(r, (unsigned)i);
    peer_clear(r, (unsigned)i);
    return CTL_ERR;
}

unsigned ctl_resp_load_replay(ctl_resp_t *r, const uint8_t *file, size_t len, ctl_now_t now) {
    uint8_t locs[CTL_LOCATORS][CTL_LOCATOR_LEN];
    int at[CTL_LOCATORS], idx[CTL_LOCATORS];
    unsigned n = 0;
    for (int i = 0; i < CTL_LOCATORS; i++) {
        if (!r->loc[i].used) continue;
        memcpy(locs[n], r->loc[i].locator, CTL_LOCATOR_LEN);
        at[n++] = i;
    }
    const unsigned damaged = ctl_replay_load(&r->replay, file, len, (const uint8_t (*)[CTL_LOCATOR_LEN])locs, n, now, idx);
    for (unsigned i = 0; i < n; i++) {
        ctl_loc_t *l = &r->loc[at[i]];
        l->replay = idx[i];
        if (r->replay.rec[idx[i]].recover_until) {
            char t[120];
            snprintf(t, sizeof(t), ": its replay record is damaged; it is refused for %u s, and the clock has to be right by then", (unsigned)(CTL_RECOVERY_WAIT / CTL_SEC));
            say(r, CTL_LOG_WARNING, t, r->peer[l->peer].name);
        }
    }
    return damaged;
}
