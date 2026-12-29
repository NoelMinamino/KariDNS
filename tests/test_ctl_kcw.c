/*
 * test_ctl_kcw.c - the frames between karidns-ctrl and the Backend (src/ctl/ctl_kcw.c), against docs/kdctl1-spec.md 14.7.  Needs no crypto library.
 */
#include "ctl_kcw.h"
#include "ctl_test.h"

static uint8_t g_tok[CTL_REQID_LEN], g_tlv[200];
static size_t g_ntlv;

static size_t request(uint8_t *out) {
    const size_t n = ctl_kcw_put_request(out, CTL_KCW_REQ_MAX, "web1", CTL_R_READ | CTL_R_NOTIFY, CTL_OP_NOTIFY, 30000, g_tok, g_tlv, g_ntlv);
    CHECK(n == 124 + g_ntlv);
    return n;
}
static size_t response(uint8_t *out) {
    ctl_kcw_put_response(out, CTL_OP_NOTIFY, CTL_ST_OK, g_tok, g_ntlv);
    memcpy(out + CTL_KCW_RESP_HDR, g_tlv, g_ntlv);
    return CTL_KCW_RESP_HDR + g_ntlv;
}

/* the whole frame is taken, every shorter piece of it asks for more, and what follows it does not matter */
static void whole(const uint8_t *b, size_t n, ctl_kcw_side_t from, bool first, ctl_kcw_t *f) {
    static uint8_t t[CTL_KCW_REQ_MAX + 9];
    for (size_t k = 0; k < n; k++) {
        uint8_t *const p = malloc(k + 1);        /* (its end is seen by ASan) */
        memcpy(p, b, k);
        CHECK(ctl_kcw_next(p, k, from, first, f) == 0);
        free(p);
    }
    memcpy(t, b, n);
    memset(t + n, 0xff, 9);
    CHECK(ctl_kcw_next(t, n + 9, from, first, f) == (int)n);
    CHECK(ctl_kcw_next(b, n, from, first, f) == (int)n);
}

static void frames(void) {
    uint8_t b[CTL_KCW_REQ_MAX];
    ctl_kcw_t f;
    uint32_t slot;
    uint64_t seq;
    ctl_kcw_token_put(g_tok, 511, 0x0102030405060708ULL);
    CHECK(memcmp(g_tok, "\0\0\1\xff\1\2\3\4\5\6\7\x08\0\0\0\0", 16) == 0 && ctl_kcw_token_get(g_tok, &slot, &seq) && slot == 511 && seq == 0x0102030405060708ULL);
    g_tok[15] = 1;
    CHECK(!ctl_kcw_token_get(g_tok, &slot, &seq));
    g_tok[15] = 0;
    CHECK(ctl_kcw_put_hello(b, 0x51) == 20 && memcmp(b, "KCW1\1\0\0\0\0\0\0\x08\0\1\0\0\0\0\0\x51", 20) == 0);
    whole(b, 20, CTL_KCW_BACKEND, true, &f);
    CHECK(f.type == CTL_KCW_HELLO && f.version == 1 && f.ceiling == 0x51);
    ctl_kcw_put_hello(b, 0);
    whole(b, 20, CTL_KCW_DAEMON, true, &f);
    CHECK(ctl_kcw_put_ceiling(b, 0x7f) == 16 && memcmp(b, "KCW1\2\0\0\0\0\0\0\x04\0\0\0\x7f", 16) == 0);
    whole(b, 16, CTL_KCW_BACKEND, false, &f);
    CHECK(f.type == CTL_KCW_CEILING && f.ceiling == 0x7f);
    CHECK(ctl_tlv_put(g_tlv, sizeof(g_tlv), &g_ntlv, CTL_T_ZONE, "example.test", 12) == CTL_OK && ctl_tlv_put(g_tlv, sizeof(g_tlv), &g_ntlv, CTL_T_VIEW, "inside", 6) == CTL_OK);
    size_t n = request(b);
    whole(b, n, CTL_KCW_DAEMON, false, &f);
    CHECK(f.type == CTL_KCW_REQUEST && strcmp(f.peer, "web1") == 0 && f.rights == (CTL_R_READ | CTL_R_NOTIFY) && f.env.op == CTL_OP_NOTIFY && f.env.deadline_ms == 30000 && f.env.body_len == g_ntlv);
    CHECK(f.tlv == b + CTL_KCW_REQ_HDR && memcmp(f.tlv, g_tlv, g_ntlv) == 0 && memcmp(f.env.request_id, g_tok, 16) == 0);
    n = response(b);
    whole(b, n, CTL_KCW_BACKEND, false, &f);
    CHECK(f.type == CTL_KCW_RESPONSE && f.env.op == CTL_OP_NOTIFY && f.env.status == CTL_ST_OK && f.tlv == b + CTL_KCW_RESP_HDR && f.env.body_len == g_ntlv && memcmp(f.env.request_id, g_tok, 16) == 0);
}

static int next(const uint8_t *b, size_t n, ctl_kcw_side_t from, bool first) {
    ctl_kcw_t f;
    return ctl_kcw_next(b, n, from, first, &f);
}
/* octet i as v: refused, also when only the header is there (n then is CTL_KCW_HDR); as it was: taken */
#define BAD(i, v) do { const uint8_t was_ = b[i]; b[i] = (uint8_t)(v); CHECK(next(b, n, from, first) == CTL_ERR); b[i] = was_; CHECK(next(b, n, from, first) == (int)n); } while (0)
#define BAD_HDR(i, v) do { const uint8_t was_ = b[i]; b[i] = (uint8_t)(v); CHECK(next(b, 12, from, first) == CTL_ERR); b[i] = was_; CHECK(next(b, 12, from, first) == 0); } while (0)

static void errors(void) {
    static uint8_t b[CTL_KCW_RESP_MAX + 1];
    ctl_kcw_side_t from = CTL_KCW_BACKEND;
    bool first = true;
    /* the magic is looked at from the first octet on */
    for (size_t i = 0; i < 4; i++) {
        memcpy(b, "KCW1", 4);
        b[i] ^= 1;
        CHECK(next(b, i, from, true) == 0 && next(b, i + 1, from, true) == CTL_ERR);
    }
    size_t n = ctl_kcw_put_hello(b, 1);
    BAD_HDR(0, 'k');
    for (int i = 5; i < 8; i++) BAD_HDR(i, 1);
    for (int t = 0; t < 256; t++) if (t != CTL_KCW_HELLO) BAD_HDR(4, t);                  /* nothing else comes first */
    BAD_HDR(11, 7);
    BAD_HDR(11, 9);
    BAD_HDR(8, 0x80);
    BAD(14, 1);
    BAD(15, 1);
    BAD(18, 1);                                  /* a right that there is not */
    CHECK(next(b, n, from, false) == CTL_ERR);   /* ... and HELLO comes only once */
    from = CTL_KCW_DAEMON;
    CHECK(next(b, n, from, true) == CTL_ERR);    /* karidns-ctrl has no ceiling to say */
    b[19] = 0;
    CHECK(next(b, n, from, true) == (int)n);
    first = false;
    n = ctl_kcw_put_ceiling(b, 1);
    CHECK(next(b, n, CTL_KCW_DAEMON, false) == CTL_ERR && next(b, n, CTL_KCW_BACKEND, true) == CTL_ERR);
    from = CTL_KCW_BACKEND;
    BAD(14, 1);
    BAD_HDR(11, 3);
    BAD_HDR(11, 5);
    for (int t = 0; t < 256; t++) if (t != CTL_KCW_CEILING && t != CTL_KCW_RESPONSE) BAD_HDR(4, t);      /* 16 to 31 are reserved, and refused like the rest */
    n = request(b);
    CHECK(next(b, n, CTL_KCW_BACKEND, false) == CTL_ERR);                                /* the Backend asks for nothing */
    from = CTL_KCW_DAEMON;
    BAD(12, 0);                                  /* no name */
    BAD(12, '/');
    BAD(12 + 20, 'x');                           /* after the end of the name */
    BAD(12 + 64 + 2, 1);                         /* a right that there is not */
    BAD(12 + 64, 1);
    for (int i = 0; i < 4; i++) BAD(12 + 68 + i, 1);
    BAD(84, 2);                                  /* the envelope of an answer */
    BAD(84 + 1, 2);
    BAD(84 + 5, 1);
    BAD(84 + 7, 1);
    BAD(84 + 11, g_ntlv + 1);
    BAD(84 + 11, g_ntlv - 1);
    BAD(84 + 11, 18);                            /* the first TLV alone: more comes than it says */
    BAD(84 + 39, 1);
    BAD(124 + 5, 13);                            /* the first TLV runs into the second */
    BAD_HDR(10, 0x20);                           /* 8204 and more */
    memcpy(b + 8, "\0\0\0\x6f", 4);              /* one octet less than a REQUEST has without TLVs */
    CHECK(next(b, 12, from, false) == CTL_ERR);
    memcpy(b + 8, "\0\0\0\x70", 4);
    CHECK(next(b, 12, from, false) == 0);
    memcpy(b + 8, "\0\0\x1f\xf4", 4);            /* 8192 with the header */
    CHECK(next(b, 12, from, false) == 0);
    b[11]++;
    CHECK(next(b, 12, from, false) == CTL_ERR);
    n = response(b);
    CHECK(next(b, n, CTL_KCW_DAEMON, false) == CTL_ERR);
    from = CTL_KCW_BACKEND;
    BAD(12, 1);
    BAD(12 + 5, CTL_ST_IN_PROGRESS);             /* the answer is the last word */
    BAD(12 + 5, CTL_ST_MAX + 1);
    BAD(12 + 7, CTL_RPC_MORE);
    BAD(12 + 15, 1);
    BAD(12 + 11, g_ntlv + 1);
    BAD(12 + 11, 18);
    BAD(52 + 5, 13);
    memcpy(b + 8, "\0\0\0\x27", 4);
    CHECK(next(b, 12, from, false) == CTL_ERR);
    memcpy(b + 8, "\0\4\0\0", 4);
    CHECK(next(b, 12, from, false) == 0);
    b[11]++;
    CHECK(next(b, 12, from, false) == CTL_ERR);
}

static void limits(void) {
    static uint8_t b[CTL_KCW_REQ_MAX + 100], tlv[CTL_KCW_REQ_MAX];
    ctl_kcw_t f;
    size_t o = 0;
    CHECK(ctl_tlv_put(tlv, sizeof(tlv), &o, CTL_T_TEXT, b, CTL_KCW_REQ_MAX - CTL_KCW_REQ_HDR - CTL_TLV_HDR) == CTL_OK && o == CTL_KCW_REQ_MAX - CTL_KCW_REQ_HDR);
    CHECK(ctl_kcw_put_request(b, sizeof(b), "p", 1, CTL_OP_STATUS, 1000, g_tok, tlv, o) == CTL_KCW_REQ_MAX && ctl_kcw_next(b, CTL_KCW_REQ_MAX, CTL_KCW_DAEMON, false, &f) == CTL_KCW_REQ_MAX && f.env.body_len == o);
    CHECK(ctl_kcw_put_request(b, sizeof(b), "p", 1, CTL_OP_STATUS, 1000, g_tok, tlv, o + 1) == 0);
    CHECK(ctl_kcw_put_request(b, 200, "p", 1, CTL_OP_STATUS, 1000, g_tok, tlv, 76) == 200 && ctl_kcw_put_request(b, 199, "p", 1, CTL_OP_STATUS, 1000, g_tok, tlv, 76) == 0);
    CHECK(ctl_kcw_put_request(b, CTL_KCW_REQ_HDR - 1, "p", 1, CTL_OP_STATUS, 1000, g_tok, NULL, 0) == 0 && ctl_kcw_put_request(b, sizeof(b), "a name", 1, CTL_OP_STATUS, 1000, g_tok, NULL, 0) == 0);
    /* the longest answer of an operation of the Backend is one frame */
    uint32_t most = 0;
    for (unsigned op = 0; op < 0x400; op++) {
        const ctl_op_t *const x = ctl_op_find((uint16_t)op);
        if (x && x->flags & CTL_OPF_BACKEND && x->resp_max > most) most = x->resp_max;
    }
    CHECK(most + CTL_KCW_HDR == CTL_KCW_RESP_MAX);
}

int main(void) {
    printf("test_ctl_kcw\n");
    RUN(frames);
    RUN(errors);
    RUN(limits);
    printf("OK\n");
    return 0;
}
