/*
 * ctl_session.c - sessions and their table (docs/kdctl1-spec.md 5.5, 6.4, 7.4).  See ctl_session.h.
 */
#include <openssl/crypto.h>
#include <stdlib.h>

#include "ctl_session.h"

_Static_assert(CTL_WINDOW_WORDS * 64 >= CTL_WINDOW + 64, "RFC 6479: the ring is at least one word larger than the window");
_Static_assert(sizeof(ctl_session_t) + CTL_CC_RECORDS * sizeof(ctl_sent_t) + 12 * 1024 <= 56 * 1024, "14.6 counts 56 KiB per session");

/* --- replay window ------------------------------------------------------------------------------------------------------------------------- */

bool ctl_window_new(const ctl_window_t *w, uint64_t pn) {
    if (pn >= w->next) return true;
    if (w->next - pn > CTL_WINDOW) return false;
    return !(w->w[pn / 64 % CTL_WINDOW_WORDS] >> (pn % 64) & 1);
}

void ctl_window_mark(ctl_window_t *w, uint64_t pn) {
    if (pn >= w->next) {
        const uint64_t from = w->next ? (w->next - 1) / 64 : 0, to = pn / 64;
        for (uint64_t i = 1; i <= to - from && i <= CTL_WINDOW_WORDS; i++) w->w[(from + i) % CTL_WINDOW_WORDS] = 0;
        w->next = pn + 1;
    }
    w->w[pn / 64 % CTL_WINDOW_WORDS] |= 1ULL << (pn % 64);
}

/* --- one session ----------------------------------------------------------------------------------------------------------------------------- */

void ctl_session_keys(ctl_session_t *s, const ctl_traffic_t *t) {
    memcpy(s->tx_key, s->initiator ? t->i2r_key : t->r2i_key, CTL_KEY_LEN);
    memcpy(s->tx_iv, s->initiator ? t->i2r_iv : t->r2i_iv, CTL_IV_LEN);
    memcpy(s->rx_key, s->initiator ? t->r2i_key : t->i2r_key, CTL_KEY_LEN);
    memcpy(s->rx_iv, s->initiator ? t->r2i_iv : t->i2r_iv, CTL_IV_LEN);
    memcpy(s->exp, t->exp, CTL_HASH_LEN);
}

int ctl_session_init(ctl_session_t *s, bool initiator, unsigned peer, ctl_pool_t *pool, const ctl_traffic_t *t, const ctl_params_t *mine, const ctl_params_t *theirs, uint64_t mono, uint64_t rtt, uint64_t granularity) {
    memset(s, 0, sizeof(*s));
    if (pool && !ctl_pool_session(pool, peer)) return CTL_ERR_LIMIT;
    if (ctl_conn_init(&s->conn, initiator, peer, pool, mine, mono, rtt, granularity) != CTL_OK) {
        if (pool) ctl_pool_session_free(pool, peer);
        return CTL_ERR;
    }
    ctl_conn_set_peer_params(&s->conn, theirs);
    s->state = initiator ? CTL_S_CONFIRMED : CTL_S_UNCONFIRMED;
    s->initiator = initiator;
    s->peer = peer;
    s->locator = -1;
    s->my_index = mine->receiver_index;
    s->peer_index = theirs->receiver_index;
    if (t) ctl_session_keys(s, t);
    s->created = s->last_rx = s->last_used = mono;
    ctl_fail_budget_init(&s->fail, mono);
    return CTL_OK;
}

void ctl_session_free(ctl_session_t *s) {
    ctl_pool_t *pool = s->conn.pool;
    ctl_conn_free(&s->conn);
    if (pool) ctl_pool_session_free(pool, s->peer);
    free(s->next_key);
    OPENSSL_cleanse(s, sizeof(*s));
}

ctl_rx_t ctl_session_rx(ctl_crypto_t *c, ctl_session_t *s, uint64_t mono, const ctl_addr_t *src, const uint8_t *d, size_t len) {
    uint32_t index;
    uint64_t pn;
    uint8_t nonce[CTL_IV_LEN], plain[CTL_DATA_PLAIN_RX_MAX];
    if (ctl_data_hdr_get(d, len, &index, &pn) != CTL_OK || index != s->my_index || !ctl_addr_eq(src, &s->remote)) return CTL_RX_DROP;
    if (pn >= CTL_MAX_PACKETS || !ctl_window_new(&s->window, pn) || !ctl_fail_budget_ok(&s->fail, mono)) return CTL_RX_DROP;
    ctl_data_nonce(s->rx_iv, pn, nonce);
    if (ctl_open(c, s->rx_key, nonce, d, CTL_DATA_HDR, d + CTL_DATA_HDR, len - CTL_DATA_HDR, plain) != CTL_OK) {
        ctl_fail_budget_failed(&s->fail, mono);
        if (++s->auth_failures < CTL_MAX_AUTH_FAIL) return CTL_RX_DROP;
        ctl_conn_close(&s->conn, CTL_CLOSE_LIMIT);
        return CTL_RX_END;
    }
    ctl_window_mark(&s->window, pn);
    s->rx_count++;
    s->last_rx = s->last_used = mono;
    const bool first = s->state == CTL_S_UNCONFIRMED;
    s->state = CTL_S_CONFIRMED;
    const int r = ctl_conn_rx(&s->conn, mono, pn, plain, len - CTL_DATA_OVERHEAD);
    if (r == CTL_ERR || s->conn.closed) return CTL_RX_END;
    return first ? CTL_RX_CONFIRMED : CTL_RX_OK;
}

size_t ctl_session_tx(ctl_crypto_t *c, ctl_session_t *s, uint64_t mono, uint8_t *out) {
    uint8_t plain[CTL_DATA_PLAIN_MAX], nonce[CTL_IV_LEN];
    ctl_sent_t what;
    bool eliciting;
    if (s->state != CTL_S_CONFIRMED || s->tx_pn >= CTL_MAX_PACKETS) return 0;
    if (s->tx_pn == CTL_MAX_PACKETS - 1) ctl_conn_close(&s->conn, CTL_CLOSE_LIMIT);      /* the last packet under this key */
    const size_t n = ctl_conn_build(&s->conn, mono, plain, sizeof(plain), &what, &eliciting);
    if (!n) return 0;
    const uint64_t pn = s->tx_pn++;                                      /* used up whatever happens next: a nonce never comes twice */
    ctl_data_hdr_put(out, s->peer_index, pn);
    ctl_data_nonce(s->tx_iv, pn, nonce);
    if (ctl_seal(c, s->tx_key, nonce, out, CTL_DATA_HDR, plain, n, out + CTL_DATA_HDR) != CTL_OK) {
        ctl_conn_close(&s->conn, CTL_CLOSE_INTERNAL);
        s->conn.close_due = false;
        return 0;
    }
    ctl_conn_sent(&s->conn, mono, pn, n + CTL_DATA_OVERHEAD, &what, eliciting);
    s->last_used = mono;
    return n + CTL_DATA_OVERHEAD;
}

static uint64_t since(uint64_t mono, uint64_t t) { return mono > t ? mono - t : 0; }

bool ctl_session_rekey_due(const ctl_session_t *s, uint64_t mono) {
    return s->tx_pn >= CTL_REKEY_PACKETS || s->rx_count >= CTL_REKEY_PACKETS || since(mono, s->created) >= CTL_REKEY_AGE;
}

bool ctl_session_expired(const ctl_session_t *s, uint64_t mono) {
    if (s->conn.closed && !s->conn.close_due) return true;
    if (s->die_at && mono >= s->die_at) return true;
    if (s->state == CTL_S_UNCONFIRMED) return since(mono, s->created) >= CTL_UNCONFIRMED_TTL;
    return since(mono, s->created) >= CTL_MAX_AGE || since(mono, s->last_rx) >= CTL_IDLE_TTL;
}

/* --- table --------------------------------------------------------------------------------------------------------------------------------------- */

ctl_session_t *ctl_sesstab_find(const ctl_sesstab_t *t, uint32_t index) {
    for (int i = 0; i < CTL_SESSIONS; i++) if (t->s[i] && t->s[i]->my_index == index) return t->s[i];
    return NULL;
}

unsigned ctl_sesstab_count(const ctl_sesstab_t *t, int peer, int state) {
    unsigned n = 0;
    for (int i = 0; i < CTL_SESSIONS; i++) n += t->s[i] && (peer < 0 || t->s[i]->peer == (unsigned)peer) && (!state || (int)t->s[i]->state == state);
    return n;
}

/* the peer's session in this state that is the oldest (UNCONFIRMED) or was used the longest ago (CONFIRMED) */
static int oldest(const ctl_sesstab_t *t, unsigned peer, ctl_state_t state, const ctl_session_t *but) {
    int at = -1;
    uint64_t when = 0;
    for (int i = 0; i < CTL_SESSIONS; i++) {
        const ctl_session_t *s = t->s[i];
        if (!s || s == but || s->peer != peer || s->state != state) continue;
        const uint64_t w = state == CTL_S_UNCONFIRMED ? s->created : s->last_used;
        if (at >= 0 && w >= when) continue;
        at = i;
        when = w;
    }
    return at;
}

int ctl_sesstab_plan(ctl_sesstab_t *t, unsigned peer, int *replaces) {
    const unsigned used = ctl_sesstab_count(t, -1, 0), own = ctl_sesstab_count(t, (int)peer, 0);
    const bool room = used < CTL_SESSIONS - CTL_SESSIONS_KEPT || (used < CTL_SESSIONS && own == 0);
    *replaces = -1;
    if (room && ctl_sesstab_count(t, (int)peer, CTL_S_UNCONFIRMED) < CTL_UNCONFIRMED_PEER) {
        int i = 0;
        while (t->s[i]) i++;
        return i;
    }
    *replaces = oldest(t, peer, CTL_S_UNCONFIRMED, NULL);
    if (*replaces >= 0) return *replaces;
    t->full++;
    return CTL_ERR_LIMIT;
}

void ctl_sesstab_drop(ctl_sesstab_t *t, int place) {
    if (!t->s[place]) return;
    if (t->ended) t->ended(t->arg, t->s[place]);
    ctl_session_free(t->s[place]);
    free(t->s[place]);
    t->s[place] = NULL;
}

void ctl_sesstab_put(ctl_sesstab_t *t, int place, int replaces, ctl_session_t *s) {
    if (replaces >= 0) ctl_sesstab_drop(t, replaces);
    t->s[place] = s;
}

void ctl_sesstab_confirmed(ctl_sesstab_t *t, const ctl_session_t *s) {
    if (ctl_sesstab_count(t, (int)s->peer, CTL_S_CONFIRMED) <= CTL_CONFIRMED_PEER) return;
    const int i = oldest(t, s->peer, CTL_S_CONFIRMED, s);
    if (i >= 0) ctl_sesstab_drop(t, i);
}

unsigned ctl_sesstab_drop_all(ctl_sesstab_t *t, int peer, int locator, const ctl_session_t *keep) {
    unsigned n = 0;
    for (int i = 0; i < CTL_SESSIONS; i++) {
        const ctl_session_t *s = t->s[i];
        if (!s || s == keep || (peer >= 0 && s->peer != (unsigned)peer) || (locator >= 0 && s->locator != locator)) continue;
        ctl_sesstab_drop(t, i);
        n++;
    }
    return n;
}
