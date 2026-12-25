/*
 * test_ctrl_json.c - the JSON of karidns-ctrl (src/ctrld/ctrl_json.c) against RFC 8259 and the limits of ctrl_json.h.
 */
#include "ctl_test.h"
#include "ctrl_json.h"

static bool ok(const char *s) {
    cj_doc_t d;
    char err[200] = "";
    const size_t n = strlen(s);
    char *const exact = malloc(n ? n : 1);       /* without a NUL: a read past the end is seen by ASan */
    CHECK(exact);
    memcpy(exact, s, n);
    const bool r = cj_parse(&d, exact, n, err, sizeof(err));
    CHECK(r || err[0]);
    cj_free(&d);
    CHECK(d.text == NULL && d.n == 0);
    free(exact);
    return r;
}

static void values(void) {
    cj_doc_t d;
    char err[200];
    const char *const s = " {\"a\" : \"x\\n\\u00e9\\ud83d\\ude00\\/\\\\\\\"\", \"n\":0,\"m\":18446744073709551615 ,\"t\":true,\"f\":false,\"z\":null,\"o\":{\"a\":1,\"b\":{}},\"\":\"\"} \r\n";
    CHECK(!cj_parse(&d, s, strlen(s), err, sizeof(err)) && strstr(err, "no value"));                          /* a second level of nesting */
    cj_free(&d);
    const char *const g = " {\"a\" : \"x\\n\\u00e9\\ud83d\\ude00\\/\\\\\\\"\", \"n\":0,\"m\":18446744073709551615 ,\"t\":true,\"f\":false,\"z\":null,\"o\":{\"a\":1,\"b\":\"in\"},\"e\":{},\"\":\"\"} \r\n";
    CHECK(cj_parse(&d, g, strlen(g), err, sizeof(err)) && d.n == 11);
    const cj_member_t *m = cj_get(&d, -1, "a");
    CHECK(m && m->type == CJ_STRING && strcmp(m->str, "x\n\xc3\xa9\xf0\x9f\x98\x80/\\\"") == 0 && m->len == strlen(m->str));
    CHECK((m = cj_get(&d, -1, "n")) && m->type == CJ_NUMBER && m->num == 0);
    CHECK((m = cj_get(&d, -1, "m")) && m->num == UINT64_MAX);
    CHECK((m = cj_get(&d, -1, "t")) && m->type == CJ_BOOL && m->on);
    CHECK((m = cj_get(&d, -1, "f")) && m->type == CJ_BOOL && !m->on);
    CHECK((m = cj_get(&d, -1, "z")) && m->type == CJ_NULL);
    CHECK((m = cj_get(&d, -1, "o")) && m->type == CJ_OBJECT);
    const int in = cj_index(&d, m);
    CHECK((m = cj_get(&d, in, "a")) && m->type == CJ_NUMBER && m->num == 1 && (m = cj_get(&d, in, "b")) && strcmp(m->str, "in") == 0 && !cj_get(&d, in, "n") && !cj_get(&d, -1, "b"));
    CHECK((m = cj_get(&d, -1, "")) && m->len == 0 && !cj_get(&d, -1, "nothing"));
    cj_free(&d);
}

static void grammar(void) {
    static const char *const GOOD[] = { "{}", " { } ", "{\"a\":1}", "{\"a\":{}}", "{\"a\":{},\"b\":{\"a\":1}}", "{\"a\":\"\\u0001\"}", "{\"a\":\"\x7f\"}", "{\"a\":\"\\b\\f\\r\\t\"}" };
    static const char *const BAD[] = {
        "", " ", "[]", "1", "\"a\"", "{", "{\"a\"", "{\"a\":", "{\"a\":1", "{\"a\":1,", "{\"a\":1,}", "{,}", "{\"a\" 1}", "{\"a\":1 \"b\":2}", "{a:1}", "{'a':1}", "{\"a\":1}}", "{\"a\":1}{}",
        "{\"a\":1} x", "{\"a\":[1]}", "{\"a\":{\"b\":{\"c\":1}}}", "{\"a\":{\"b\":1}", "{\"a\":{,}}", "{\"a\":1,\"a\":2}", "{\"a\":1,\"\\u0061\":2}", "{\"o\":{\"a\":1,\"a\":2}}", "{\"a\":tru}", "{\"a\":True}", "{\"a\":nul",
        "{\"a\":-1}", "{\"a\":01}", "{\"a\":1.0}", "{\"a\":1e3}", "{\"a\":1E3}", "{\"a\":+1}", "{\"a\":18446744073709551616}", "{\"a\":99999999999999999999999}", "{\"a\":\"\\x\"}", "{\"a\":\"\\",
        "{\"a\":\"\\u12\"}", "{\"a\":\"\\u12g4\"}", "{\"a\":\"\\ud800\"}", "{\"a\":\"\\ud800x\"}", "{\"a\":\"\\ud800\\n12345\"}", "{\"a\":\"\\ud800\\ud800\"}", "{\"a\":\"\\udc00\"}", "{\"a\":\"\\u0000\"}", "{\"a\":\"\t\"}",
        "{\"a\":\"\xff\"}", "{\"a\":\"\xc0\x80\"}", "{\"a\":\"\xed\xa0\x80\"}", "{\"a\":\"\xc3\"}", "{\"\xff\":1}", "{\"a\":\"abc", "{\"a\":1/**/}", "{\"a\":NaN}",
    };
    for (size_t i = 0; i < sizeof(GOOD) / sizeof(GOOD[0]); i++) CHECK(ok(GOOD[i]));
    for (size_t i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++) if (ok(BAD[i])) { fprintf(stderr, "accepted: %s\n", BAD[i]); exit(1); }
    /* 32 members, and the text says where the error is */
    char b[2000], err[200];
    cj_doc_t d;
    for (int n = 31; n <= 33; n++) {
        size_t o = 0;
        b[o++] = '{';
        for (int i = 0; i < n; i++) o += (size_t)snprintf(b + o, sizeof(b) - o, "%s\"k%d\":%d", i ? "," : "", i, i);
        b[o++] = '}';
        CHECK(cj_parse(&d, b, o, err, sizeof(err)) == (n <= CJ_MEMBERS));
        cj_free(&d);
    }
    CHECK(!cj_parse(&d, "{\"a\":x}", 7, err, sizeof(err)) && strcmp(err, "no value (character 6)") == 0);
    cj_free(&d);
    char tiny[4];
    CHECK(!cj_parse(&d, "{\"a\":x}", 7, tiny, sizeof(tiny)) && strlen(tiny) == 3);
    cj_free(&d);
}

static void writing(void) {
    cj_out_t o;
    cj_out_init(&o, 10000);
    cj_open(&o, NULL, '{');
    cj_str(&o, "s", "a\"\\\n\x7f\xff\xc3\xa9\xc2\x9b" "31m\xc2\xa0\xc2", 16);
    cj_u64(&o, "u", UINT64_MAX);
    cj_i64(&o, "i", INT64_MIN);
    cj_bool(&o, "t", true);
    cj_bool(&o, "f", false);
    cj_hex(&o, "h", (const uint8_t *)"\x00\xab\x10", 3);
    cj_open(&o, "rows", '[');
    for (int i = 0; i < 2; i++) {
        cj_open(&o, NULL, '{');
        cj_u64(&o, "n", (uint64_t)i);
        cj_close(&o, '}');
    }
    cj_close(&o, ']');
    cj_open(&o, "e", '{');
    cj_close(&o, '}');
    cj_close(&o, '}');
    CHECK(!o.bad && strcmp(o.p, "{\"s\":\"a\\\"\\\\\\u000a\\u007f\xef\xbf\xbd\xc3\xa9\\u009b31m\xc2\xa0\xef\xbf\xbd\",\"u\":18446744073709551615,\"i\":-9223372036854775808,\"t\":true,\"f\":false,\"h\":\"00ab10\","
                                "\"rows\":[{\"n\":0},{\"n\":1}],\"e\":{}}") == 0 && o.len == strlen(o.p));
    cj_out_free(&o);
    /* the limit: what does not fit sets `bad`, and nothing comes after it */
    cj_out_init(&o, 10);
    cj_raw(&o, "0123456789");
    CHECK(!o.bad && o.len == 10);
    cj_raw(&o, "x");
    CHECK(o.bad && strcmp(o.p, "0123456789") == 0);
    cj_raw(&o, "");
    CHECK(o.len == 10);
    cj_out_free(&o);
    /* any octets come back from the reader when they are UTF-8 without NUL */
    for (int round = 0; round < 3000; round++) {
        char s[40], err[200];
        const size_t n = t_rand() % sizeof(s);
        for (size_t i = 0; i < n; i++) s[i] = (char)(1 + t_rand() % 127);
        if (n > 8) memcpy(s + 3, round & 1 ? "\xc2\x85" : "\xe2\x80\xae", round & 1 ? 2 : 3);
        cj_doc_t d;
        cj_out_init(&o, 1000);
        cj_open(&o, NULL, '{');
        cj_str(&o, "k", s, n);
        cj_close(&o, '}');
        CHECK(cj_parse(&d, o.p, o.len, err, sizeof(err)));
        const cj_member_t *m = cj_get(&d, -1, "k");
        CHECK(m && m->len == n && memcmp(m->str, s, n) == 0);
        cj_free(&d);
        cj_out_free(&o);
    }
}

static void octets(void) {
    static const char *const PLAIN[] = { "", "f", "fo", "foo", "foob", "fooba", "foobar" }, *const TEXT[] = { "", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy" };     /* RFC 4648 section 10 */
    uint8_t b[300], c[300];
    cj_out_t o;
    for (int i = 0; i < 7; i++) {
        char want[20];
        snprintf(want, sizeof(want), "\"%s\"", TEXT[i]);
        cj_out_init(&o, 100);
        cj_base64(&o, NULL, (const uint8_t *)PLAIN[i], strlen(PLAIN[i]));
        CHECK(strcmp(o.p, want) == 0);
        cj_out_free(&o);
        CHECK(cj_unbase64(TEXT[i], strlen(TEXT[i]), b, 6) == (long)strlen(PLAIN[i]) && memcmp(b, PLAIN[i], strlen(PLAIN[i])) == 0);
    }
    static const char *const BAD[] = { "Z", "Zg=", "Zh==", "Zm9=", "Z===", "====", "Zg==Zg==", "Zm 9", "Zm9v\n", "Zm-v", "=Zg=" };
    for (size_t i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++) CHECK(cj_unbase64(BAD[i], strlen(BAD[i]), b, sizeof(b)) == -1);
    CHECK(cj_unbase64("Zm9v", 4, b, 2) == -1 && cj_unbase64("Zm\0v", 4, b, 9) == -1);
    for (size_t n = 0; n < sizeof(b); n++) {
        t_fill(b, n);
        cj_out_init(&o, 1000);
        cj_base64(&o, NULL, b, n);
        CHECK(cj_unbase64(o.p + 1, o.len - 2, c, sizeof(c)) == (long)n && memcmp(b, c, n) == 0);
        cj_out_free(&o);
    }
    CHECK(cj_unhex("00aBff", b, 3) && b[0] == 0 && b[1] == 0xab && b[2] == 0xff && cj_unhex("", b, 0));
    CHECK(!cj_unhex("00aBf", b, 3) && !cj_unhex("00aBff0", b, 3) && !cj_unhex("00aBfg", b, 3) && !cj_unhex("0 aBff", b, 3));
}

int main(void) {
    printf("Running tests of the JSON of karidns-ctrl...\n");
    RUN(values);
    RUN(grammar);
    RUN(writing);
    RUN(octets);
    printf("[PASS] ctrl_json\n");
    return 0;
}
