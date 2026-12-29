/*
 * ctrl_admin.c - the admin socket of `karidns-ctrl serve`: what root asks for with `karictl remote` (docs/kdctl1-spec.md 9, 10; the text protocol: dns_ctrl_admin.h).
 *
 * The other side is root, but what it is shown comes from the network in part (the name that a client suggests): everything is escaped here, and again by karictl.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <openssl/crypto.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "ctrl_json.h"
#include "ctrl_serve.h"

#define LINE_US (10 * CTL_SEC)                   /* a command has to be there, or something of an answer to be read, within this */

/* === answers =============================================================================================================================================================== */

/* An answer can have held the code of an enrollment, which is wiped when it is not needed any more (6.8) */
static void out_free(admin_conn_t *k) {
    if (k->out) OPENSSL_cleanse(k->out, k->out_cap);
    free(k->out);
    k->out = NULL;
    k->out_cap = 0;
}

static void conn_close(ctrl_serve_t *s, admin_conn_t *k) {
    if (s->adm_enroll == (int)(k - s->adm)) s->adm_enroll = -1;          /* the window stays open: root can decide on another connection (9.2) */
    close(k->fd);
    out_free(k);
    memset(k, 0, sizeof(*k));
    k->fd = -1;
}

static void filter(ctrl_serve_t *s, admin_conn_t *k, bool on) {
    struct kevent ev;
    if (k->writing == on) return;
    k->writing = on;
    EV_SET(&ev, k->fd, EVFILT_WRITE, on ? EV_ADD : EV_DELETE, 0, 0, NULL);
    (void)kevent(s->kq, &ev, 1, NULL, 0, NULL);
}

/* writes what waits, and closes the connection when that was all of a last answer */
static void conn_write(ctrl_serve_t *s, admin_conn_t *k) {
    while (k->out_at < k->out_len) {
        const ssize_t n = send(k->fd, k->out + k->out_at, k->out_len - k->out_at, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN) return filter(s, k, true);
        if (n <= 0) return conn_close(s, k);
        k->out_at += (size_t)n;
        k->until = serve_now().mono + LINE_US;
    }
    k->out_at = k->out_len = 0;
    out_free(k);
    filter(s, k, false);
    if (k->state == ADM_CLOSING) conn_close(s, k);
}

/* a value: printing ASCII without a space and '%' as it is, the rest as %XX.  out has room for 3 * n + 1 */
static const char *esc(const char *in, size_t n, char *out) {
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        const unsigned char c = (unsigned char)in[i];
        if (c > ' ' && c < 0x7f && c != '%') out[o++] = (char)c;
        else o += (size_t)snprintf(out + o, 4, "%%%02X", c);
    }
    out[o] = '\0';
    return out;
}

static void add(admin_conn_t *k, const char *p, size_t n) {
    if (k->out_len + n > ADMIN_OUT_MAX) return;
    if (k->out_len + n > k->out_cap) {           /* (not realloc(): what it frees is not wiped) */
        const size_t cap = 2 * (k->out_len + n);
        char *const q = malloc(cap);
        if (!q) return;
        if (k->out_len) memcpy(q, k->out, k->out_len);
        out_free(k);
        k->out = q;
        k->out_cap = cap;
    }
    memcpy(k->out + k->out_len, p, n);
    k->out_len += n;
}

/* the code of an enrollment, without a buffer that keeps it: say() has one */
static void say_code(admin_conn_t *k, char code[CTL_CODE_TEXT]) {
    add(k, "CODE ", 5);
    add(k, code, strlen(code));
    add(k, "\n", 1);
    OPENSSL_cleanse(code, CTL_CODE_TEXT);
}

/* adds to the answer; it is sent by conn_write() */
static void say(admin_conn_t *k, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void say(admin_conn_t *k, const char *fmt, ...) {
    char b[2000];
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    if (n > 0 && (size_t)n < sizeof(b)) add(k, b, (size_t)n);
}

/* the last line; what is written before it goes with it */
static void finish(ctrl_serve_t *s, admin_conn_t *k, const char *what, const char *text) {
    say(k, "%s %s\n", what, text);
    if (s->adm_enroll == (int)(k - s->adm)) s->adm_enroll = -1;
    k->state = ADM_CLOSING;
    k->until = serve_now().mono + LINE_US;
    conn_write(s, k);
}

static void refuse(ctrl_serve_t *s, admin_conn_t *k, const char *code, const char *fmt, ...) __attribute__((format(printf, 4, 5)));
static void refuse(ctrl_serve_t *s, admin_conn_t *k, const char *code, const char *fmt, ...) {
    char b[1500];
    va_list ap;
    int n = snprintf(b, sizeof(b), "%s ", code);
    va_start(ap, fmt);
    vsnprintf(b + n, sizeof(b) - (size_t)n, fmt, ap);
    va_end(ap);
    finish(s, k, "ERROR", b);
}

static void hex(const uint8_t *b, size_t n, char *out) { for (size_t i = 0; i < n; i++) snprintf(out + 2 * i, 3, "%02x", b[i]); }

static void rights_text(uint32_t r, char out[128]) {
    size_t n = 0;
    snprintf(out, 128, "-");
    for (uint32_t bit = 1; ctl_right_name(bit); bit <<= 1) if (r & bit) n += (size_t)snprintf(out + n, 128 - n, "%s%s", n ? "," : "", ctl_right_name(bit));
}

static void time_text(uint64_t us, char out[40]) {
    const time_t t = (time_t)(us / CTL_SEC);
    struct tm tm;
    if (!gmtime_r(&t, &tm) || strftime(out, 40, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0) snprintf(out, 40, "?");
}

/* === the command line ======================================================================================================================================================== */

#define ARGS_MAX 8
typedef struct {
    int n;
    struct { char *key, *val; bool used; } a[ARGS_MAX];
} args_t;

/* cuts "key=value key=value" at its spaces and decodes %XX in place; false: it is not of that form */
static bool args_get(char *p, args_t *a) {
    memset(a, 0, sizeof(*a));
    for (char *w = strtok(p, " "); w; w = strtok(NULL, " ")) {
        char *const eq = strchr(w, '=');
        if (!eq || a->n == ARGS_MAX) return false;
        *eq = '\0';
        char *o = eq + 1;
        for (const char *i = eq + 1; *i; i++) {
            uint8_t c;
            const char two[3] = { i[0] == '%' ? i[1] : 0, i[0] == '%' && i[1] ? i[2] : 0, 0 };
            if (*i != '%') *o++ = *i;
            else if (cj_unhex(two, &c, 1) && c) *o++ = (char)c, i += 2;
            else return false;
        }
        *o = '\0';
        a->a[a->n].key = w;
        a->a[a->n++].val = eq + 1;
    }
    return true;
}

static const char *arg(args_t *a, const char *key) {
    for (int i = 0; i < a->n; i++) {
        if (a->a[i].used || strcmp(a->a[i].key, key) != 0) continue;
        a->a[i].used = true;
        return a->a[i].val;
    }
    return NULL;
}

/* an argument that nobody has asked for is an error: half an understood command would be worse than none */
static bool all_used(const args_t *a) {
    for (int i = 0; i < a->n; i++) if (!a->a[i].used) return false;
    return true;
}

static bool flag(args_t *a, const char *key) {
    const char *const v = arg(a, key);
    return v && strcmp(v, "1") == 0;
}

static bool rights_get(const char *text, uint32_t *r) {
    char t[128], *last = NULL;
    *r = 0;
    if (snprintf(t, sizeof(t), "%s", text) >= (int)sizeof(t)) return false;
    for (char *w = strtok_r(t, ",", &last); w; w = strtok_r(NULL, ",", &last)) {
        const uint32_t one = ctl_right_from_name(w);
        if (!one) return false;
        *r |= one;
    }
    return *r != 0;
}

static void enroll_tick(ctrl_serve_t *s, admin_conn_t *k, uint64_t mono);

/* === the commands ================================================================================================================================================================ */

static void bad(ctrl_serve_t *s, admin_conn_t *k, const char *what) { refuse(s, k, CTRL_ADMIN_E_REQUEST, "%s", what); }

static void c_enroll(ctrl_serve_t *s, admin_conn_t *k, args_t *a) {
    const char *const name = arg(a, "name"), *const allow = arg(a, "allow"), *const minutes = arg(a, "minutes"), *const fpr = arg(a, "fpr"), *const pubkey = arg(a, "pubkey");
    static uint8_t pk[CTL_PK_LEN];
    uint8_t f[CTL_FPR_LEN];
    char code[CTL_CODE_TEXT], fp[2 * CTL_FPR_LEN + 1], rights[128];
    uint32_t r;
    const long m = minutes ? strtol(minutes, NULL, 10) : CTL_ENROLL_MINUTES;
    if (!all_used(a) || !name || !allow || !rights_get(allow, &r) || m < 1 || m > CTL_ENROLL_MINUTES || (fpr && !cj_unhex(fpr, f, sizeof(f))) || (pubkey && !cj_unhex(pubkey, pk, sizeof(pk)))) {
        return bad(s, k, "enroll needs name=, allow=, and perhaps minutes=1..10, fpr= or pubkey=");
    }
    const ctl_now_t now = serve_now();
    if (s->adm_enroll >= 0) enroll_tick(s, &s->adm[s->adm_enroll], now.mono);      /* its window may have been closed in this turn */
    const int rc = ctl_resp_enroll(s->r, now, name, r, (unsigned)m, fpr ? f : NULL, pubkey ? pk : NULL, code);
    if (rc == CTL_ERR_BUSY) return refuse(s, k, CTRL_ADMIN_E_BUSY, "an enrollment window is open already, for the peer %s; close it with `karictl remote cancel`", s->r->win.name);
    if (rc != CTL_OK) return refuse(s, k, CTRL_ADMIN_E_REFUSED, "%s", ctl_resp_find_peer(s->r, name) >= 0 ? "a peer has this name already" : !ctl_name_ok(name) ? "a name is 1 to 63 characters of A-Z a-z 0-9 . _ -" : "there is no room for another peer");
    rights_text(r, rights);
    hex(s->r->server[0].h, CTL_FPR_LEN, fp);
    ctrl_log(LOG_NOTICE, "enrollment opened for %ld min: peer %s, rights %s%s", m, name, rights, fpr || pubkey ? ", with a key that was announced" : "");
    s->window_text[0] = '\0';
    s->window_id = s->r->win.until;
    s->adm_enroll = (int)(k - s->adm);
    k->state = ADM_ENROLL;
    snprintf(k->name, sizeof(k->name), "%s", name);
    if (r & ~s->r->ceiling) {
        rights_text(r & ~s->r->ceiling, rights);
        say(k, "NOTE permissions-ceiling of this server does not allow: %s.  The peer cannot do it until that is changed\n", rights);
    }
    say_code(k, code);
    conn_write(s, k);
}

/* approve, from any connection */
static void decide(ctrl_serve_t *s, admin_conn_t *k, const char *name, const char *fpr) {
    uint8_t f[CTL_FPR_LEN];
    if (!cj_unhex(fpr, f, sizeof(f))) return bad(s, k, "the fingerprint has 32 hexadecimal digits");
    const int rc = ctl_resp_approve(s->r, serve_now(), name, f);
    if (rc == CTL_ERR_NOT_FOUND) return refuse(s, k, CTRL_ADMIN_E_NOT_FOUND, "no client waits for approval with this name and fingerprint");
    if (rc == CTL_ERR_IO) return refuse(s, k, CTRL_ADMIN_E_STORAGE, "the peer could not be stored; the window is still open, so it can be approved again");
    if (rc != CTL_OK) return refuse(s, k, CTRL_ADMIN_E_REJECTED, "the key belongs to another peer or was revoked meanwhile; the window is closed");
    if (k->state == ADM_COMMAND) finish(s, k, "OK", "approved");         /* (the connection that opened the window hears it from admin_tick()) */
}

static const char *fpr_of(const ctl_peer_t *p, int state, char out[2 * CTL_FPR_LEN + 1]) {
    for (int i = 0; i < 2; i++) {
        if (p->state[i] != state) continue;
        hex(p->key[i].h, CTL_FPR_LEN, out);
        return out;
    }
    return "-";
}

static void c_peers(ctrl_serve_t *s, admin_conn_t *k) {
    const ctl_now_t now = serve_now();
    unsigned n = 0;
    for (int i = 0; i < CTL_PEERS; i++) {
        const ctl_peer_t *const p = &s->r->peer[i];
        char rights[128], a[2 * CTL_FPR_LEN + 1], b[2 * CTL_FPR_LEN + 1], last[40] = "-", out[40] = "-";
        uint64_t ts = 0, met = 0, until = 0;
        if (!p->used) continue;
        for (int l = 0; l < CTL_LOCATORS; l++) {
            const ctl_loc_t *const x = &s->r->loc[l];
            if (!x->used || x->peer != i || x->replay < 0) continue;
            const uint64_t t = ctl_replay_out_until(&s->r->replay, x->replay, now);
            if (s->r->replay.rec[x->replay].last_ts > ts) ts = s->r->replay.rec[x->replay].last_ts;
            if (x->met > met) met = x->met;
            if (t > until) until = t;
        }
        /* (after a recovery the record is ahead of the clock, and says nothing about a handshake) */
        if (met) time_text(met, last);
        else if (ts > now.wall) snprintf(last, sizeof(last), "unknown");
        else if (ts) time_text(ts, last);
        if (until) time_text(until + CTL_SEC - 1, out);                  /* (rounded up) */
        rights_text(p->rights, rights);
        say(k, "ROW name=%s rights=%s key=%s new-key=%s last=%s out-until=%s sessions=%u server-key=%s\n", p->name, rights, fpr_of(p, CTL_KEY_ACTIVE, a), fpr_of(p, CTL_KEY_PENDING, b), last, out,
            ctl_sesstab_count(&s->r->sess, i, 0), !s->r->have_next ? "current" : p->next_acked ? "confirmed" : "unconfirmed");
        n++;
    }
    char t[60];
    snprintf(t, sizeof(t), "%u peer%s, %u revoked key%s", n, n == 1 ? "" : "s", s->r->nrevoked, s->r->nrevoked == 1 ? "" : "s");
    finish(s, k, "OK", t);
}

static void c_feeds(ctrl_serve_t *s, admin_conn_t *k) {
    static const char *const STATE[] = { [REPL_PEER_OK] = "ok", [REPL_PEER_BEHIND] = "behind", [REPL_PEER_SILENT] = "silent", [REPL_PEER_NEVER] = "never", [REPL_PEER_NO_LIST] = "no-list" };
    const ctl_now_t now = serve_now();
    ctrl_repl_row_t w;
    for (unsigned i = 0; ctrl_repl_row(s->repl, &i, now, &w);) {
        char asked[24] = "-", right[24] = "-";
        if (w.asked != UINT64_MAX) snprintf(asked, sizeof(asked), "%llu", (unsigned long long)w.asked);
        if (w.right != UINT64_MAX) snprintf(right, sizeof(right), "%llu", (unsigned long long)w.right);
        say(k, "ROW peer=%s feed=%s state=%s asked=%s right=%s fetches=%u enrolled=%s\n", w.peer, w.feed, STATE[w.state], asked, right, w.fetches, ctl_resp_find_peer(s->r, w.peer) >= 0 ? "yes" : "no");
    }
    finish(s, k, "OK", "end");
}

static void row(admin_conn_t *k, const char *item, uint64_t v) { say(k, "ROW item=%s value=%llu\n", item, (unsigned long long)v); }

static void put_row(void *k, const char *item, uint64_t v) { row(k, item, v); }

/* The counters of this process, in `karictl remote show` and in STATUS (docs/kdctl1-spec.md 15) */
void ctrl_counters(ctrl_serve_t *s, void (*put)(void *arg, const char *name, uint64_t v), void *arg) {
    static const char *const DROP[CTL_D_COUNT] = { "format", "locator", "address", "time", "budget", "tag", "slot", "body", "verify-budget", "signature", "limit", "share", "storage", "data" };
    const ctl_resp_t *const r = s->r;
    const uint64_t mono = serve_now().mono;
    char one[40];
    unsigned slots = 0;                          /* (one whose time is over is freed when the next fragment comes) */
    for (int i = 0; i < CTL_SLOTS; i++) slots += r->reasm.slot[i].type && mono - r->reasm.slot[i].started < CTL_SLOT_TTL;
    put(arg, "slots", slots);
    put(arg, "sessions", ctl_sesstab_count(&r->sess, -1, 0));
    put(arg, "sessions-full", r->sess.full);
    put(arg, "received", s->received);
    put(arg, "governor-pauses", s->pauses);
    put(arg, "handshakes", r->handshakes);
    for (int i = 0; i < CTL_D_COUNT; i++) {
        snprintf(one, sizeof(one), "drop-%s", DROP[i]);
        put(arg, one, r->drops[i]);
    }
    put(arg, "tag-guarantee", r->budget.tag_guarantee_used);
    put(arg, "tag-shared", r->budget.tag_shared_used);
    put(arg, "verify-guarantee", r->budget.ver_guarantee_used);
    put(arg, "verify-shared", r->budget.ver_shared_used);
    put(arg, "tx-datagrams-handshake", s->tx_handshake);
    put(arg, "tx-datagrams-session", s->tx_session);
    put(arg, "tx-queue-full", s->tx_full);
    put(arg, "state-writes", s->writes);
    put(arg, "removals-not-stored", s->r->unsaved ? s->r->nunsaved : 0);
    put(arg, "replay-write-errors", r->replay.write_errors);
}

static void c_show(ctrl_serve_t *s, admin_conn_t *k) {
    const ctl_resp_t *const r = s->r;
    const uint64_t mono = serve_now().mono;
    char t[2 * CTL_FPR_LEN + 1], rights[128];
    say(k, "ROW item=name value=%s\n", r->name);
    hex(r->server[0].h, CTL_FPR_LEN, t);
    say(k, "ROW item=server-key value=%s\n", t);
    hex(r->server[1].h, CTL_FPR_LEN, t);
    say(k, "ROW item=next-server-key value=%s\n", r->have_next ? t : "-");
    rights_text(r->ceiling, rights);
    say(k, "ROW item=permissions-ceiling value=%s\n", rights);
    if (s->set.allow_set) row(k, "allow-from", s->set.nallow);
    else say(k, "ROW item=allow-from value=-\n");
    row(k, "bulk-rate-limit", s->set.rate);
    row(k, "datagrams-per-second", s->set.dgrams);
    row(k, "enrollment-open", r->win.open && mono < r->win.until);
    if (r->win.open && mono < r->win.until) {
        say(k, "ROW item=enrollment-peer value=%s\n", r->win.name);
        row(k, "enrollment-waits", r->win.confirmed);
        row(k, "enrollment-seconds", (r->win.until - mono) / CTL_SEC);
    }
    ctrl_counters(s, put_row, k);
    row(k, "backend-link", s->kcw.up);
    for (int i = 0; r->have_next && i < CTL_PEERS; i++) if (r->peer[i].used && !r->peer[i].next_acked) say(k, "ROW item=next-key-unconfirmed value=%s\n", r->peer[i].name);
    for (int l = 0; l < CTL_LOCATORS; l++) {
        const ctl_loc_t *const x = &r->loc[l];
        if (!x->used || x->replay < 0) continue;
        const ctl_replay_rec_t *const e = &r->replay.rec[x->replay];
        if (e->recover_until > mono) say(k, "ROW item=recovery value=%s,%llu\n", r->peer[x->peer].name, (unsigned long long)((e->recover_until - mono) / CTL_SEC + 1));
    }
    finish(s, k, "OK", "end");
}

/* revoke and remove: a peer is out.  The difference is what becomes of its keys */
static void c_out(ctrl_serve_t *s, admin_conn_t *k, args_t *a, bool revoke) {
    const char *const name = arg(a, "name");
    char list[600] = "";
    size_t n = 0;
    if (!name || !all_used(a)) return bad(s, k, revoke ? "revoke needs name=" : "remove needs name=");
    if (s->flush != FL_NONE) return refuse(s, k, CTRL_ADMIN_E_BUSY, "another peer is being revoked or removed");
    const int peer = ctl_resp_find_peer(s->r, name);
    snprintf(k->name, sizeof(k->name), "%s", name);
    /* What the DNS process has accepted already goes on.  Looked up now: afterwards the place of the peer can be another one's */
    for (int i = 0; i < CTL_CALLS; i++) {
        const ctl_call_t *const c = &s->r->rpc.call[i];
        if (c->used && c->running && c->peer == (unsigned)peer && c->op->flags & CTL_OPF_BACKEND && n < sizeof(list) - 40) n += (size_t)snprintf(list + n, sizeof(list) - n, " %s", c->op->name);
    }
    const int rc = revoke ? ctl_resp_revoke(s->r, name) : ctl_resp_remove(s->r, name);
    if (rc == CTL_ERR_NOT_FOUND) return refuse(s, k, CTRL_ADMIN_E_NOT_FOUND, "there is no such peer");
    if (n) say(k, "ROW running=%s\n", list + 1);
    /* 0 octets from here on, once the queue to the helper is empty (10.3 step 3) */
    k->state = ADM_FLUSH;
    k->stored = rc == CTL_OK;
    k->revoke = revoke;
    (void)serve_flush(s);
}

void admin_flushed(ctrl_serve_t *s) {
    for (int i = 0; i < ADMIN_CONNS; i++) {
        admin_conn_t *const k = &s->adm[i];
        if (k->state != ADM_FLUSH) continue;
        if (k->stored && k->revoke) finish(s, k, "OK", "revoked: nothing is sent to this peer any more");
        else if (k->stored) finish(s, k, "OK", "removed: nothing is sent to this peer any more.  Its key was not revoked: with a new code it can be enrolled again.  Do not do that when somebody else may have the key; that host needs a new one");
        else refuse(s, k, CTRL_ADMIN_E_STORAGE, "the peer is out, but that could not be stored: a restart would bring it back.  Correct the state directory and repeat this command before the next restart");
    }
}

/* the peers a command stumbles over, in one line */
static void peers_with(const ctl_resp_t *r, bool pending, char out[600]) {
    size_t n = 0;
    out[0] = '\0';
    for (int i = 0; i < CTL_PEERS && n < 500; i++) {
        const ctl_peer_t *const p = &r->peer[i];
        if (!p->used || (pending ? p->state[0] != CTL_KEY_PENDING && p->state[1] != CTL_KEY_PENDING : p->next_acked)) continue;
        n += (size_t)snprintf(out + n, 600 - n, "%s%s", n ? ", " : "", p->name);
    }
    if (n >= 500) snprintf(out + n, 600 - n, ", ...");
}

static void c_rotate(ctrl_serve_t *s, admin_conn_t *k, args_t *a) {
    const bool server = flag(a, "server-key"), drop = flag(a, "drop-pending"), end = flag(a, "finish"), force = flag(a, "force");
    char list[600], t[800], f[2 * CTL_FPR_LEN + 1];
    unsigned left = 0;
    if (!all_used(a) || !server || (drop && end) || (force && !end)) return bad(s, k, "rotate needs server-key=1, and perhaps drop-pending=1, or finish=1 and force=1");
    if (!end) {
        if (s->r->have_next) return refuse(s, k, CTRL_ADMIN_E_REFUSED, "there is a new server key already; end that rotation with --finish");
        const int rc = ctl_resp_rotate_server(s->r, drop);
        peers_with(s->r, true, list);
        if (rc == CTL_ERR_BUSY) return refuse(s, k, CTRL_ADMIN_E_BUSY, "these peers have a new key that they have not used yet: %s.  Wait for them, or delete those keys with --drop-pending (their old keys go on working)", list);
        if (rc != CTL_OK) return refuse(s, k, CTRL_ADMIN_E_STORAGE, "the new key could not be stored; the current one stays in use");
        hex(s->r->server[1].h, CTL_FPR_LEN, f);
        ctrl_log(LOG_NOTICE, "a new server key was made, fingerprint %s; the peers get it with their next connection", f);
        snprintf(t, sizeof(t), "a new server key was made, fingerprint %s; every peer gets it with its next connection.  `karictl remote show` lists those that have not confirmed it", f);
        return finish(s, k, "OK", t);
    }
    peers_with(s->r, false, list);
    const int rc = ctl_resp_rotate_finish(s->r, serve_now(), force, &left);
    if (rc == CTL_ERR_BUSY) return refuse(s, k, CTRL_ADMIN_E_BUSY, "an enrollment window is open, and its code names the key that would go; wait for its end or close it with `karictl remote cancel`");
    if (rc == CTL_ERR_NOT_FOUND) return refuse(s, k, CTRL_ADMIN_E_NOT_FOUND, "no rotation of the server key is under way");
    if (rc == CTL_ERR_LIMIT) return refuse(s, k, CTRL_ADMIN_E_REFUSED, "%u peer%s not confirmed the new key: %s.  With --force they are removed and have to be enrolled again", left, left == 1 ? " has" : "s have", list);
    if (rc != CTL_OK) return refuse(s, k, CTRL_ADMIN_E_STORAGE, "the change could not be stored; repeat the command");
    ctrl_log(LOG_NOTICE, "the old server key was deleted");
    snprintf(t, sizeof(t), "the old server key was deleted%s%s", left ? "; to be enrolled again: " : "", left ? list : "");
    finish(s, k, "OK", t);
}

static void command(ctrl_serve_t *s, admin_conn_t *k, char *line) {
    static const char HELLO[] = CTRL_ADMIN_VERSION " ";
    args_t a;
    if (strncmp(line, HELLO, sizeof(HELLO) - 1) != 0) return bad(s, k, "karictl and karidns-ctrl are of different versions");
    char *const c = line + sizeof(HELLO) - 1, *rest = strchr(c, ' ');
    char none[1] = "";
    if (rest) *rest++ = '\0';
    if (!args_get(rest ? rest : none, &a)) return bad(s, k, "an argument that is not key=value");
    if (strcmp(c, "enroll") == 0) return c_enroll(s, k, &a);
    if (strcmp(c, "revoke") == 0) return c_out(s, k, &a, true);
    if (strcmp(c, "remove") == 0) return c_out(s, k, &a, false);
    if (strcmp(c, "rotate") == 0) return c_rotate(s, k, &a);
    if (strcmp(c, "approve") == 0) {
        const char *const name = arg(&a, "name"), *const fpr = arg(&a, "fpr");
        return name && fpr && all_used(&a) ? decide(s, k, name, fpr) : bad(s, k, "approve needs name= and fpr=");
    }
    if (a.n) return bad(s, k, "an argument that this command does not have, or a command that is not known");
    if (strcmp(c, "peers") == 0) return c_peers(s, k);
    if (strcmp(c, "feeds") == 0) return c_feeds(s, k);
    if (strcmp(c, "show") == 0) return c_show(s, k);
    if (strcmp(c, "cancel") != 0) return bad(s, k, "a command that is not known");
    if (ctl_resp_cancel(s->r, serve_now()) != CTL_OK) return refuse(s, k, CTRL_ADMIN_E_NOT_FOUND, "no enrollment window is open");
    finish(s, k, "OK", "the enrollment window is closed");
}

/* the answer to PENDING */
static void answer(ctrl_serve_t *s, admin_conn_t *k, const char *line) {
    if (strncmp(line, "APPROVE ", 8) == 0) return decide(s, k, k->name, line + 8);
    if (strcmp(line, "REJECT") != 0) return bad(s, k, "neither APPROVE nor REJECT");
    (void)ctl_resp_cancel(s->r, serve_now());                            /* admin_tick() says the end */
}

/* === connections ==================================================================================================================================================================== */

void admin_accept(ctrl_serve_t *s) {
    uid_t uid = (uid_t)-1;
    gid_t gid;
    cap_rights_t r;
    struct kevent ev;
    int i = 0;
    const int fd = accept4(CTL_FD_ADMIN, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) return;
    cap_rights_init(&r, CAP_READ, CAP_WRITE, CAP_EVENT, CAP_GETSOCKOPT); /* (it has taken over those of the listener, which are more) */
    while (i < ADMIN_CONNS && s->adm[i].state != ADM_FREE) i++;
    EV_SET(&ev, fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
    /* The mode of the socket file lets root in and nobody else; this holds also when somebody has changed it */
    if ((cap_rights_limit(fd, &r) != 0 && errno != ENOSYS) || getpeereid(fd, &uid, &gid) != 0 || uid != 0 || i == ADMIN_CONNS || kevent(s->kq, &ev, 1, NULL, 0, NULL) != 0) {
        if (uid != 0) ctrl_log(LOG_WARNING, "a process of uid %d was turned away from the admin socket", (int)uid);
        close(fd);
        return;
    }
    s->adm[i].fd = fd;
    s->adm[i].state = ADM_COMMAND;
    s->adm[i].until = serve_now().mono + LINE_US;
}

void admin_event(ctrl_serve_t *s, const struct kevent *ev) {
    admin_conn_t *k = s->adm;
    while (k < s->adm + ADMIN_CONNS && (k->state == ADM_FREE || k->fd != (int)ev->ident)) k++;
    if (k == s->adm + ADMIN_CONNS) return;                               /* closed in this turn */
    if (ev->filter == EVFILT_WRITE) return conn_write(s, k);
    const ssize_t n = recv(k->fd, k->in + k->have, sizeof(k->in) - 1 - k->have, MSG_DONTWAIT);
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
    if (n <= 0) return conn_close(s, k);
    k->have += (size_t)n;
    k->in[k->have] = '\0';
    char *const end = memchr(k->in, '\n', k->have);
    if (!end && k->have < sizeof(k->in) - 1) return;
    const bool one = end && end == k->in + k->have - 1 && strlen(k->in) == k->have;      /* one line, nothing after it and no NUL in it */
    k->have = 0;
    if (!one) return bad(s, k, "one line is expected, of 8,191 characters at most");
    *end = '\0';
    if (k->state == ADM_COMMAND) command(s, k, k->in);
    else if (k->state == ADM_ENROLL && k->asked) answer(s, k, k->in);
    else bad(s, k, "nothing was asked");
}

/* what has become of the window that this connection opened */
static void enroll_tick(ctrl_serve_t *s, admin_conn_t *k, uint64_t mono) {
    const ctl_window_enroll_t *const w = &s->r->win;
    if (!w->open || mono >= w->until || w->until != s->window_id) {
        if (ctl_resp_find_peer(s->r, k->name) >= 0) return finish(s, k, "OK", "enrolled and approved");
        return refuse(s, k, CTRL_ADMIN_E_REJECTED, "%s", s->window_text[0] ? s->window_text : "the window was closed");
    }
    if (w->refused && !k->noted && !k->asked) {
        k->noted = true;
        say(k, "NOTE a client has used the code, but its key %s, so it hears nothing.  It needs a new key: see NEW KEY in karidns-ctrl(8)\n", w->refused);
        conn_write(s, k);
        if (s->adm_enroll < 0) return;           /* (the connection was over) */
    }
    if (!w->confirmed || k->asked || w->expect || w->expect_key) return;
    char a[INET6_ADDRSTRLEN] = "?", f[2 * CTL_FPR_LEN + 1], name[3 * CTL_NAME_LEN + 1];
    k->asked = true;
    inet_ntop(w->from.family == 4 ? AF_INET : AF_INET6, w->from.addr, a, sizeof(a));
    hex(w->key.h, CTL_FPR_LEN, f);
    say(k, "PENDING name=%s fpr=%s from=%s port=%u suggested=%s\n", w->name, f, a, w->from.port, esc(w->suggested, strlen(w->suggested), name));
    ctrl_log(LOG_NOTICE, "enrollment: %s port %u waits for approval as peer %s, key fingerprint %s", a, w->from.port, w->name, f);
    conn_write(s, k);
}

void admin_tick(ctrl_serve_t *s, uint64_t mono) {
    if (s->adm_enroll >= 0) enroll_tick(s, &s->adm[s->adm_enroll], mono);
    for (int i = 0; i < ADMIN_CONNS; i++) {
        admin_conn_t *const k = &s->adm[i];
        const bool waits = k->state == ADM_COMMAND || k->state == ADM_CLOSING || (k->state != ADM_FREE && k->out_len > 0);
        if (waits && mono >= k->until) conn_close(s, k);
    }
}

uint64_t admin_deadline(const ctrl_serve_t *s) {
    uint64_t t = UINT64_MAX;
    for (int i = 0; i < ADMIN_CONNS; i++) {
        const admin_conn_t *const k = &s->adm[i];
        if ((k->state == ADM_COMMAND || k->state == ADM_CLOSING || (k->state != ADM_FREE && k->out_len > 0)) && k->until < t) t = k->until;
    }
    if (s->adm_enroll >= 0 && s->r->win.open && s->r->win.until < t) t = s->r->win.until;
    return t;
}
