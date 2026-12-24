/*
 * test_karictl_report.c - the anonymizer, the secret redactor and the output file of karictl support-report (tools/admin/karictl_report.c, 0.8 B4).
 *
 * What is checked: every kind of secret is gone with and without --names; without --names no zone name, address, path or other name of the
 * input is in the output, the same name gets the same pseudonym in the configuration and in the replies, and what a reader needs (KariDNS's own
 * words, numbers, prefix lengths, loopback addresses, versions, counters) is still there; the report file is new, 0600, and never written through
 * a link.  Portable: no server, no network.
 */
#include "tools/admin/karictl_report.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_run, g_fail;
#define CHECK(cond, ...) do { g_run++; if (!(cond)) { g_fail++; fprintf(stderr, "[FAIL] line %d: ", __LINE__); fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); } } while (0)
#define EQ(got, want) do { char *g_ = (got); CHECK(strcmp(g_, want) == 0, "\n  got  <%s>\n  want <%s>", g_, want); free(g_); } while (0)

/* takes the text out of b */
static char *text_of(kr_buf_t *b) {
    char *r = strdup(b->p ? b->p : "");
    CHECK(!b->oom && (!b->p || strlen(b->p) == b->len), "buffer: oom %d, %zu bytes", b->oom, b->len);
    kr_buf_free(b);
    if (!r) abort();
    return r;
}
static char *conf(kr_anon_t *a, const char *s) { kr_buf_t b = { 0 }; kr_config(a, s, strlen(s), &b); return text_of(&b); }
static char *text(kr_anon_t *a, const char *s) { kr_buf_t b = { 0 }; kr_text(a, s, strlen(s), &b); return text_of(&b); }
static char *path(kr_anon_t *a, const char *s) { kr_buf_t b = { 0 }; kr_path(a, s, &b); return text_of(&b); }
static char *conf1(bool names, const char *s) { kr_anon_t *a = kr_anon_new(names); char *r = conf(a, s); CHECK(!kr_anon_failed(a), "failed"); kr_anon_free(a); return r; }
static char *text1(bool names, const char *s) { kr_anon_t *a = kr_anon_new(names); char *r = text(a, s); CHECK(!kr_anon_failed(a), "failed"); kr_anon_free(a); return r; }

static void test_names(void) {
    /* zones: numbered in their order, one pseudonym whatever the case and the final dot, hosts under their zone, the reverse trees */
    EQ(conf1(false, "zone \"corp.test\" { type primary; file \"zones/corp.test.zone\"; };\nzone \"b.test\" IN { type secondary; };\n"),
       "zone \"zone-001.example\" { type primary; file \"zones/zone-001.example.zone\"; };\nzone \"zone-002.example\" IN { type secondary; };\n");
    EQ(conf1(false, "zone Corp.Test. { }; zone \"corp.test\" { }; zone \"2.0.192.in-addr.arpa\" { }; zone \"8.b.d.0.ip6.arpa\" { }; zone \".\" { }; zone lan { };"),
       "zone zone-001.example. { }; zone \"zone-001.example\" { }; zone \"zone-002.in-addr.arpa\" { }; zone \"zone-003.ip6.arpa\" { }; zone \".\" { }; zone zone-004.example { };");
    EQ(conf1(false, "server-names { ns1.sub.corp.test; NS1.sub.corp.test; ns2.other.test; *.corp.test; };\nzone corp.test { };"),
       "server-names { host-001.zone-001.example; host-001.zone-001.example; zone-002.example; *.zone-001.example; };\nzone zone-001.example { };");
    /* a zone inside another one is a zone, not a host */
    EQ(conf1(false, "zone corp.test { }; zone sub.corp.test { }; also-notify { x.sub.corp.test; };"),
       "zone zone-001.example { }; zone zone-002.example { }; also-notify { host-001.zone-002.example; };");
    /* other names: a kind and a number, the same one where the name is used, also before it is declared; KariDNS's own words stay */
    EQ(conf1(false, "options { allow-transfer { key acme-xfer; !office; }; user \"karidns\"; group acmedns; server-id \"acme1\"; };\nkey \"acme-xfer\" { algorithm hmac-sha256; };\nacl office { any; };\n"
                    "view \"Partner\" { match-clients { office; }; };\nzone x.test { in-view partner; };\n"),
       "options { allow-transfer { key key-001; !acl-001; }; user \"karidns\"; group group-001; server-id \"server-id-001\"; };\nkey \"key-001\" { algorithm hmac-sha256; };\nacl acl-001 { any; };\n"
       "view \"view-001\" { match-clients { acl-001; }; };\nzone zone-001.example { in-view view-001; };\n");
    EQ(conf1(false, "acme-option yes; logging { channel acmelog { file \"/var/log/acme/q.log\" versions 3 size 10M; severity info; }; category queries { acmelog; }; };"),
       "name-001 yes; logging { channel channel-001 { file \"/var/log/path-001/path-002.log\" versions 3 size 10M; severity info; }; category queries { channel-001; }; };");
    /* free text in quotes, and what looks like a connection string */
    EQ(conf1(false, "version \"run by Acme\"; hostname none; x \"a=b\"; hinfo \"Acme-CPU\" \"\";"),
       "version \"[text removed]\"; hostname none; name-001 \"[text removed]\"; hinfo \"name-002\" \"\";");
    EQ(conf1(false, "interval 60; ttl 1d12h; rate 1.5; pct 5%; v 1.2.3; w 12x;"), "interval 60; name-001 1d12h; name-002 1.5; name-003 5%; name-004 name-005; name-006 name-007;");
}

static void test_addresses(void) {
    EQ(conf1(false, "acl a1 { 10.1.2.3; 10.1.2.0/24; !10.1.2.3; 10/8; 172.16/12; 127.0.0.1; 127.0.0.0/8; 0.0.0.0/0; 2001:4860::1; 2001:4860:0::1/64; ::1; ::1/128; fe80::1%em0; ::ffff:10.1.2.3; };"),
       "acl acl-001 { 192.0.2.1; 192.0.2.2/24; !192.0.2.1; 192.0.2.3/8; 192.0.2.4/12; 127.0.0.1; 127.0.0.0/8; 0.0.0.0/0; 2001:db8::1; 2001:db8::1/64; ::1; ::1/128; 2001:db8::2[...]; 2001:db8::3; };");
    kr_anon_t *a = kr_anon_new(false);
    EQ(text(a, "from 10.1.2.3#5353 (10.1.2.3:53), [2a00::5]:53 and 2a00::5: refused. At 12:34:56 10.1.2.3."),
       "from 192.0.2.1#5353 (192.0.2.1:53), [2001:db8::1]:53 and 2001:db8::1: refused. At 12:34:56 192.0.2.1.");
    EQ(text(a, "x 10.1.2.3/24 y 10.1.2.3-old z 10.1.2.3x ::1 255.255.255.255 1.2.3.4.5 2a00::5g"),
       "x 192.0.2.1/24 y name-001 z name-002 ::1 255.255.255.255 name-003 2001:db8::1g");
    EQ(text(a, "2a00::5.53 > 2a00::7.40001: 2a00::5; 2a00::123456 1:2:3:4:5:6:7:8:9 dead::x"),
       "2001:db8::1.53 > 2001:db8::2.40001: 2001:db8::1; 2001:db8::3 2001:db8::4:9 2001:db8::5x");
    EQ(conf(a, "acl b { 2a00::5g; 2a00::5.53; };"), "acl acl-001 { 2001:db8::1[...]; 2001:db8::1[...]; };");
    /* an address whose end was cut off; versions, times and numbers are none */
    EQ(text(a, "at \"db\" (10.20.30\nat (10\nat (2a00:14\nat 10.20.30, 2a00:1450:40 and 10.20.30. or 10.20.30... at 10.20.30#53 x=10.20.30\n"),
       "at \"name-004\" ([address]\nat ([address]\nat ([address]\nat [address], [address] and [address]. or [address]... at [address]#53 x=[address]\n");
    EQ(text(a, "KariDNS 0.8.0 karictl: 0.8.0 OpenSSL: OpenSSL 3.0.16 11 Feb 2025; version 1.2.3, SQLite 3.46.0 v 1.2.3 ver 1.2.3 karidns.version=0.8.0 KariDNS/0.8.0 PostgreSQL 17.2.1 v1.2.3 0.8.0-dev?"),
       "KariDNS 0.8.0 karictl: 0.8.0 OpenSSL: OpenSSL 3.0.16 11 Feb 2025; version 1.2.3, SQLite 3.46.0 v 1.2.3 ver 1.2.3 karidns.version=0.8.0 KariDNS/0.8.0 PostgreSQL 17.2.1 v1.2.3 [address]-dev?");
    EQ(text(a, "12:34:56 100:02:03 12:34:56.789 2026-12-23 03:12:08 23.12.2026 1.5 10.20 1.2.3.test (5 s) 300.1.2 1..2 ab:cd:zz"),
       "12:34:56 100:02:03 12:34:56.789 2026-12-23 03:12:08 23.12.2026 1.5 10.20 zone-001.example (5 s) 300.1.2 1..2 ab:cd:zz");
    /* the three documentation networks, then a tag */
    kr_buf_t b = { 0 };
    for (int i = 0; i < 800; i++) {
        char t[64];
        snprintf(t, sizeof(t), "10.9.%d.%d\n", i / 250, i % 250);
        kr_text(a, t, strlen(t), &b);
    }
    CHECK(b.p && strstr(b.p, "\n198.51.100.1\n") && strstr(b.p, "\n203.0.113.254\n") && strstr(b.p, "\n<ip-763>\n") && !strstr(b.p, "10.9."), "800 addresses:\n%s", b.p ? b.p : "-");
    kr_buf_free(&b);
    kr_anon_free(a);
}

static void test_paths(void) {
    kr_anon_t *a = kr_anon_new(false);
    kr_learn_config(a, "zone corp.test { }; view partner { };", 37);
    EQ(path(a, "/usr/local/etc/karidns/karidns.conf"), "/usr/local/etc/karidns/karidns.conf");
    EQ(path(a, "/home/alice/dns/corp.test.zone"), "/home/path-001/path-002/zone-001.example.zone");
    EQ(path(a, "/home/alice/partner.key"), "/home/path-001/view-001.key");
    EQ(path(a, "../zones/./db.corp.test"), "../zones/./host-001.zone-001.example");
    EQ(path(a, "/var/log/named/queries.log.2"), "/var/log/named/queries.log.2");
    EQ(path(a, "/var/db/db.10.1.2"), "/var/db/path-003");
    EQ(path(a, "/var/db/corp.test.signed.zone"), "/var/db/zone-001.example.signed.zone");
    EQ(path(a, "/var/db/my zone file"), "/var/db/path-004");
    EQ(path(a, ""), "");
    EQ(text(a, "cannot open /home/alice/x.zone: No such file, see (/var/log/alice)."), "cannot open /home/path-001/path-005.zone: No such file, see (/var/log/path-001).");
    /* blanks in a path: a known place of the text, quotes, a '/' in one of the next words */
    kr_anon_t *b = kr_anon_new(false);
    EQ(text(b, "configuration file: /home/a/Acme Corp/My Conf  \nstate-file: /home/a/Acme Corp/hot.list at_start=loaded\nstate-file: none (not set)\nconfiguration file: Acme  Corp/x.conf"),
       "configuration file: /home/path-001/path-002/path-003  \nstate-file: /home/path-001/path-002/hot.list at_start=loaded\nstate-file: none (not set)\nconfiguration file: path-004/path-005.conf");
    EQ(text(b, "open \"/home/a/Acme Corp/My Conf\": no; /home/a/Acme Corp/x.conf: no; /home/a/Acme Big Old Corp/x/Two Three/y.conf, /home/a and b, /home/a or /etc now"),
       "open \"/home/path-001/path-002/path-003\": no; /home/path-001/path-002/path-005.conf: no; /home/path-001/path-006/path-005/path-007/path-008.conf, /home/path-001 and b, /home/path-001 or /etc now");
    EQ(text(b, "view \"My Corp\" now"), "view \"[text removed]\" now");
    kr_anon_free(b);
    EQ(conf(a, "include \"secret-keys.conf\"; pid-file none; file my-secret;"), "include \"path-006.conf\"; pid-file none; file path-007;");
    kr_anon_free(a);
    a = kr_anon_new(true);
    EQ(path(a, "/home/alice/corp.test.zone"), "/home/alice/corp.test.zone");
    kr_anon_free(a);
}

/* what the server keeps of an error text (AS_ERR of dns_db_ingest.c) */
static void cut119(char *to, const char *s) { memcpy(to, s, 119); to[119] = 0; }

/* the replies of the server: names of the configuration and names that come with a key or a word before them */
static void test_text(void) {
    kr_anon_t *a = kr_anon_new(false);
    kr_learn_config(a, "zone corp.test { }; zone lan { }; view partner { }; key \"77\" { };", 65);
    kr_learn_host(a, "dns7.acme.test");
    kr_learn_host(a, "localhost");
    kr_learn_host(a, "");
    EQ(text(a, "version: KariDNS 0.8.0 (Authoritative)\nrunning on dns7.acme.test: FreeBSD amd64 15.1-RELEASE-p3\nconfiguration file: conf/acme.conf\nCPUs found: 77\n"),
       "version: KariDNS 0.8.0 (Authoritative)\nrunning on zone-003.example: FreeBSD amd64 15.1-RELEASE-p3\nconfiguration file: conf/path-001.conf\nCPUs found: 77\n");
    EQ(text(a, "running on otherbox: x\ndns7 DNS7"), "running on host-002: x\nhost-001 host-001");
    EQ(text(a, "zone=CORP.test view=- mode=guarded user=joe state=up pid=5\nzone=new view=extra2 user=- last_exit=signal:9\n"),
       "zone=zone-001.example view=- mode=guarded user=user-001 state=up pid=5\nzone=zone-004.example view=view-002 user=- last_exit=signal:9\n");
    EQ(text(a, "zone new view extra2: serial 7\nzone directory: 5 elements\n  view partner: last poll never\nstate: pass running in 2 view(s): partner, extra3\n"),
       "zone zone-004.example view view-002: serial 7\nzone directory: 5 elements\n  view view-001: last poll never\nstate: pass running in 2 view(s): view-001, view-003\n");
    EQ(text(a, "    waiting for the signer: 3 zone(s): lan, bz, ...\nzones: 5 in lan\n"), "    waiting for the signer: 3 zone(s): zone-002.example, zone-005.example, ...\nzones: 5 in zone-002.example\n");
    EQ(text(a, "store.view.0.name=partner\nstore.uuid=ab12\nstore.memory.limit_bytes=5\nipc.router.worker.spilled=0\nstore.zone.name=qz\nstore.recon.pass.view=none\ncorp.test=1\n"),
       "store.view.0.name=view-001\nstore.uuid=id-001\nstore.memory.limit_bytes=5\nipc.router.worker.spilled=0\nstore.zone.name=zone-006.example\nstore.recon.pass.view=none\nzone-001.example=1\n");
    EQ(text(a, "m{zone=\"lan\",view=\"partner\",proto=\"udp\"} 1\ne{event=\"router.worker.x\"} 2\nq{other=\"thing\"} 3\nb{version=\"0.8.0\"} 1\n"),
       "m{zone=\"zone-002.example\",view=\"view-001\",proto=\"udp\"} 1\ne{event=\"router.worker.x\"} 2\nq{other=\"name-001\"} 3\nb{version=\"0.8.0\"} 1\n");
    EQ(text(a, "could not translate host name \"db1\" to address; user 'joe' of 'db.acme.test'; the zones' own, doesn't; \"see www.acme.test now\" and \"open"),
       "could not translate host name \"name-002\" to address; user 'user-001' of 'zone-007.example'; the zones' own, doesn't; \"see zone-008.example now\" and [text removed]");
    EQ(text(a, "state-file: none (not set), state-file: /var/db/acme/hot.list at_start=loaded, server-id s7, e.g. this, i.e. that... done."),
       "state-file: none (not set), state-file: /var/db/path-001/hot.list at_start=loaded, server-id server-id-001, e.g. this, i.e. that... done.");
    /* the error codes of the log lines are kept, what looks like one is a name (dns_error_codes.h) */
#define X(ID, code, levels, calls, prefix, desc) CHECK(kr_vocab_has(a, code), "%s is not kept", code);
#include "dns_error_codes.h"
#undef X
    EQ(text(a, "[Zone] (zone.load.parse) zone corp.test\n[Zone] (zone.load.acme) x\n"), "[Zone] (zone.load.parse) zone zone-001.example\n[Zone] (zone-009.example) x\n");
    /* the server keeps 119 characters of an error of the loader */
    char e[256];
    cut119(e, "connection to server at \"db.acme.test\" (10.20.30.40), port 5432 failed: FATAL:  role \"acmecorp_production_account_of_the_dns_team");
    CHECK(strlen(e) == 119, "%zu characters", strlen(e));
    strcat(e, "\nnext: \"lan\"\n");
    EQ(text(a, e), "connection to server at \"zone-007.example\" (192.0.2.1), port 5432 failed: FATAL:  role [text removed]\nnext: \"zone-002.example\"\n");
    cut119(e, "could not connect to the database of the zones, the loader will try again: server at \"db.acme.test\" port 5432 (10.20.30.40)");
    CHECK(strcmp(e + 110, "(10.20.30") == 0, "cut at <%s>", e + 110);
    EQ(text(a, e), "could not connect to the database of the zones, the loader will try again: server at \"zone-007.example\" port 5432 ([address]");
    EQ(text(a, "\"see 'acme corp\" b 'x y\nz"), "\"see [text removed]\" b [text removed]\nz");
    EQ(text(a, "running on ::1: a view 10.1.1.1 b"), "running on ::1: a view 192.0.2.2 b");
    CHECK(!kr_anon_failed(a), "failed");
    EQ(text(a, "ftp://db9/x root@bld1:/usr/src"), "ftp://host-003/x root@host-004:/usr/path-002");
    kr_anon_free(a);
    a = kr_anon_new(true);
    kr_learn_host(a, "dns7.acme.test");
    EQ(text(a, "running on dns7.acme.test: 10.1.2.3 /home/alice"), "running on dns7.acme.test: 10.1.2.3 /home/alice");
    kr_anon_free(a);
}

#define URL64 "q1W2e3R4t5Y6u7I8-9P0aSdFgHj_lZxCvBnM1234567"
#define HEX32 "00112233445566778899aabbccddeeff"
#define B64 "q1W2e3R4t5Y6u7I8o9P0aSdFgHjKlZxCvBnM1234567="
/* every secret is gone, with and without --names */
static void test_secrets(void) {
    static const char *const in_conf[] = {
        "key k { algorithm hmac-sha256; secret \"" B64 "\"; };",
        "key k { secret " B64 "; };",
        "key k { SECRET\n\t\"" B64 "\" ; };",
        "key k { \"secret\" \"" B64 "\"; };",
        "key k { secret /* c */ \"HUNTER2x\"; }; # HUNTER2x\n// HUNTER2x\n/* HUNTER2x */ a \"HUNTER2x\"; file \"/x/HUNTER2x\"; key HUNTER2x { };",
        "key k { secret \"HUNTER\n2\nHUNTER\"; };",
        "key k { secret \"HUNTER",
        "key k { secret HUNTER",
        "key k { secret HUNTER }; acl b { any; };",
        "secret { \"HUNTER\"; HUNTER; { HUNTER; }; };",
        "key secret { x HUNTER; };",
        "options { cookie-secret \"00112233445566778899aabbccddeeff\"; cookie-secret HUNTER; };",
        "zone p.test { type program; program-args { \"--token\"; \"HUNTER\"; }; };",
        "database { password \"HUNTER\"; db-password= HUNTER; api_token: HUNTER; };",
        "database { conninfo \"host=h password=HUNTER dbname=d\"; };",
        "database { conninfo \"host=h password = 'HUNTER \\' HUNTER' dbname=d\"; };",
        "database { conninfo \"postgres://joe:HUNTER@h/db\"; };",
        "database { conninfo \"postgres://h/db?user=joe&password=HUNTER\"; };",
        "database { password=HUNTER; };",
        "x \"-----BEGIN PRIVATE KEY-----\nHUNTER\n-----END PRIVATE KEY-----\";",
        "x \"-----BEGIN EC PRIVATE KEY-----\nHUNTER\";",
        "x \"" B64 "\"; y " B64 ";",
        "database { conninfo \"postgres://joe:pa'HUNTER@h/db\"; };",
        "database { conninfo \"postgres://joe:pa<HUNTER>x@h/db\"; dsn postgres://joe:pa\"HUNTER\"@h/db; };",
        "database { conninfo \"postgres://joe:pa HUNTER@h/db\"; };",
        "x \"key-" B64 "\"; x.\"" URL64 "\"; y x." URL64 ";",
        "http { header \"Authorization: Bearer HUNTER\"; authorization \"Basic HUNTER\"; bearer HUNTER; };",
    };
    static const char *const in_text[] = {
        "connection to postgresql://joe:HUNTER@db/x failed", "https://HUNTER@host/", "password=HUNTER", "PGPASSWORD=HUNTER x", "Password : HUNTER", "{\"password\":\"HUNTER\"}", "'secret': 'HUNTER'",
        "client_secret=\"HUNTER HUNTER\"", "totp=HUNTER", "webhook-hmac: HUNTER", "run --password HUNTER", "x --api-token=HUNTER y", "_secret=HUNTER", "pass=HUNTER", "secret=\"HUNTER",
        "-----BEGIN RSA PRIVATE KEY-----\nHUNTER\n-----END RSA PRIVATE KEY-----\nrest", "key " B64, "/" B64, HEX32,
        "to postgres://joe:pa'HUNTER@h/db failed", "to postgres://joe:pa\"HUNTER@h/db failed", "to postgres://joe:<HUNTER@h/db failed", "to postgres://joe:pa>HUNTER@h/db failed",
        "\"postgres://joe:pa'HUNTER@h/db\" failed", "to 'postgres://joe:p@/HUNTER@h/db'", "to postgres://joe:HUNTER", "to postgres://joe:pa HUNTER@h/db",
        "to postgres://joe:#HUNTER", "to postgres://joe:'HUNTER", "to postgres://joe:#HUN TER@h/db",
        "key-" B64, "x." B64, "x=" B64, "x=" HEX32, "key-" HEX32, "(" URL64 ")", "key_" URL64 " x", "x." URL64, "eyJhbGciOiJ9.eyJzdWIiOiJ9.HUNTER",
        "Authorization: Bearer HUNTER", "authorization: bearer HUNTER x", "Authorization: Digest a=HUNTER, b=\"HUNTER\"", "{\"Authorization\":\"Basic HUNTER\"}", "-H 'Authorization: Token HUNTER' x",
        "sent bearer HUNTER", "Bearer\tHUNTER", "password=\"HUNTER\nHUNTER\"", "password=\"a\nHUNTER \"HUNTER\"",
    };
    for (int names = 0; names < 2; names++) {
        for (size_t i = 0; i < sizeof(in_conf) / sizeof(in_conf[0]); i++) {
            char *r = conf1(names, in_conf[i]);
            CHECK(!strstr(r, "HUNTER") && !strstr(r, "q1W2e3") && !strstr(r, "00112233"), "configuration %zu (names %d): %s", i, names, r);
            CHECK(strstr(r, "[REDACTED]") || (!names && strstr(r, "[text removed]")), "configuration %zu (names %d) says nothing: %s", i, names, r);
            free(r);
        }
        for (size_t i = 0; i < sizeof(in_text) / sizeof(in_text[0]); i++) {
            char *r = text1(names, in_text[i]);
            CHECK(!strstr(r, "HUNTER") && !strstr(r, "q1W2e3") && !strstr(r, "00112233") && (strstr(r, "[REDACTED]") || (!names && (strstr(r, "[text removed]") || !strcmp(r, "/path-001")))), "text %zu (names %d): %s", i, names, r);
            free(r);
        }
    }
    /* a secret of the configuration is found in a reply too, and the text after a secret statement is not lost */
    kr_anon_t *a = kr_anon_new(true);
    EQ(conf(a, "key k { secret \"plainwords\"; }; secret plainwords; zone corp.test { file \"/home/alice/corp.test.zone\"; };  # note\n\n\n\nview v { };\n"),
       "key k { secret \"[REDACTED]\"; }; secret [REDACTED]; zone corp.test { file \"/home/alice/corp.test.zone\"; };\n\nview v { };\n");
    EQ(text(a, "error near plainwords here"), "error near [REDACTED] here");
    /* inside a word, over a name, and the longer one of two that start the same way */
    EQ(text(a, "xplainwordsy x.plainwords postgres://plainwords:x@h"), "x[REDACTED]y x.[REDACTED] postgres://[REDACTED]:[REDACTED]@h");
    EQ(conf(a, "secret \"plainwords and more\"; secret \"two words\"; a two words; b two\rwords plainwo\rrds;"),
       "secret \"[REDACTED]\"; secret \"[REDACTED]\"; a [REDACTED]; b twowords [REDACTED];");
    EQ(text(a, "plainwords and more, plainwords and"), "[REDACTED], [REDACTED] and");
    kr_anon_free(a);
    EQ(conf1(false, "key acme-secret { algorithm hmac-sha256; secret \"x\"; }; keys { acme-secret; };"),
       "key key-001 { algorithm hmac-sha256; secret \"[REDACTED]\"; }; keys { key-001; };");
    /* what only looks like one */
    EQ(text1(true, "password authentication failed; first pass: done; password-file=/x; no token here; https://host/a, Secret in config too long\npassword=\nnext"),
       "password authentication failed; first pass: done; password-file=/x; no token here; https://host/a, Secret in config too long\npassword=\nnext");
}

/* what is no secret, with --names: hosts, ports, paths, long names */
static void test_no_secrets(void) {
    static const char *const same[] = {
        "http://h:80 http://h:80/x, (http://h:443) \"http://h:8053\" http://[::1]:80/ https://h: x http://h/a:b https://h?x:y",
        "/usr/local/etc/karidns/zones/Example2/corp.test.zone /home/Alice/dns-zones_2024/view-Internal2/corp.test.zone",
        "ab12cd34-0011-2233-4455-66778899aabb karidns-support-report-20261223-120000.txt a-host-name-with-many-parts-and-numbers-12.corp.test",
        "bearer", "the authorization failed", "FreeBSD 15.1-RELEASE-p3 KariDNS 0.8.0",
    };
    for (size_t i = 0; i < sizeof(same) / sizeof(same[0]); i++) EQ(text1(true, same[i]), same[i]);
}

/* sizes: a word that is too long is left out, and neither one long word nor many secrets make the work grow with their square */
static void test_large(void) {
    enum { BIG = 512 << 10 };
    char *big = malloc(BIG + 1);
    if (!big) abort();
    static const char *const unit[] = { "a.", "://", "://a:b", "://a@", "eyJ", "_eyJ", "(", "::", "a/", ".zone", "password", "'", "x ://a:b ", "/a b ", "-----BEGIN" };
    for (size_t u = 0; u < sizeof(unit) / sizeof(unit[0]); u++) {
        const size_t l = strlen(unit[u]);
        for (size_t i = 0; i < BIG; i++) big[i] = unit[u][i % l];
        big[BIG] = '\0';
        for (int names = 0; names < 2; names++) { free(text1(names, big)); free(conf1(names, big)); }
    }
    memset(big, 'n', 5000);
    snprintf(big + 5000, 100, " x \"%s", "b c\" 10.1.2.3");
    EQ(text1(false, big), "[text removed] x \"b c\" 192.0.2.1");
    big[4096] = ' ';
    char *r = text1(false, big);
    CHECK(strlen(r) == strlen(big) + 1 && r[0] == 'n', "a word of 4096 characters stays: %.40s", r);
    free(r);
    memset(big, 'n', 5000);
    memcpy(big, "zone ", 5);
    snprintf(big + 5000, 100, "; port 53;");
    EQ(conf1(false, big), "zone [text removed]; port 53;");
    free(big);
    /* 100000 secrets, and each one is found */
    kr_anon_t *a = kr_anon_new(false);
    kr_buf_t c = { 0 }, t = { 0 }, o = { 0 };
    char w[80];
    for (int i = 0; i < 100000; i++) {
        snprintf(w, sizeof(w), "secret \"%08x-value\";\n", (unsigned)i * 2654435761u);
        kr_puts(&c, w);
        snprintf(w, sizeof(w), "n%08x-value\n", (unsigned)i * 2654435761u);
        kr_puts(&t, w);
    }
    kr_learn_config(a, c.p, c.len);
    kr_text(a, t.p, t.len, &o);
    CHECK(o.p && !strstr(o.p, "value") && o.len == 100000 * strlen("n[REDACTED]\n"), "100000 secrets: %zu bytes, %.60s", o.len, o.p ? o.p : "-");
    CHECK(!kr_anon_failed(a), "failed");
    kr_buf_free(&c); kr_buf_free(&t); kr_buf_free(&o);
    kr_anon_free(a);
}

static void test_syntax(void) {
    EQ(conf1(false, ""), "");
    EQ(conf1(false, "\n\n# only a comment\n/* open"), "");
    EQ(conf1(false, "options{port 53;}//x\r\n#y\nacl/*z*/b{any;};"), "options{port 53;}\n\nacl acl-001{any;};");
    EQ(conf1(true, "a \"x\001y\";"), "a \"x y\";");
    kr_buf_t b = { 0 };
    kr_anon_t *a = kr_anon_new(false);
    kr_config(a, "port 53;\0port 54;", 17, &b);
    EQ(text_of(&b), "port 53;port 54;");
    b.len = 0;
    kr_config(a, "\"port\0password=hunter2\"", 23, &b);
    EQ(text_of(&b), "\"[REDACTED]\"");
    b.len = 0;
    kr_config(a, "\"port\0foo\"", 10, &b);
    EQ(text_of(&b), "\"[text removed]\"");
    b.len = 0;
    kr_text(a, "10.1.2.3:53: refused, 127.0.0.1:53: ok", 38, &b);
    EQ(text_of(&b), "192.0.2.1:53: refused, 127.0.0.1:53: ok");
    b.len = 0;
    /* 20000 zones: the table grows, the numbers stay in order, a second look gives the same names */
    for (int pass = 0; pass < 2; pass++)
        for (int i = 0; i < 20000; i++) {
            char t[64], want[64];
            snprintf(t, sizeof(t), "zone z%d.test;", i);
            snprintf(want, sizeof(want), "zone zone-%03d.example;", i + 1);
            kr_config(a, t, strlen(t), &b);
            if (!b.p || strcmp(b.p, want) != 0) { CHECK(0, "zone %d: %s", i, b.p ? b.p : "-"); pass = 2; break; }
            b.len = 0;
        }
    kr_buf_free(&b);
    CHECK(kr_vocab_has(a, "zone") && kr_vocab_has(a, "restart-on-crash") && kr_vocab_has(a, "ZONESUB") && !kr_vocab_has(a, "acme"), "the vocabulary");
    CHECK(!kr_anon_failed(a), "failed");
    kr_anon_free(a);
    kr_anon_free(NULL);
}

static void test_file(void) {
    char dir[] = "/tmp/karictl_report.XXXXXX", p[128], q[128], err[256] = "";
    struct stat st;
    if (!mkdtemp(dir)) { CHECK(0, "mkdtemp: %s", strerror(errno)); return; }
    snprintf(p, sizeof(p), "%s/r.txt", dir);
    snprintf(q, sizeof(q), "%s/target", dir);
    const mode_t old = umask(0);
    CHECK(kr_check_output(p, err, sizeof(err)) && lstat(p, &st) != 0, "nothing there: %s", err);
    int fd = kr_open_output(p, err, sizeof(err));
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && (st.st_mode & 07777) == 0600, "umask 0: fd %d mode %o %s", fd, (unsigned)(st.st_mode & 07777), err);
    if (fd >= 0) close(fd);
    CHECK(kr_open_output(p, err, sizeof(err)) == -1 && strstr(err, "exists already"), "an existing file: %s", err);
    CHECK(!kr_check_output(p, err, sizeof(err)) && strstr(err, "exists already"), "an existing file, checked: %s", err);
    unlink(p);
    umask(0777);
    fd = kr_open_output(p, err, sizeof(err));
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && (st.st_mode & 07777) == 0600, "umask 0777: fd %d mode %o %s", fd, (unsigned)(st.st_mode & 07777), err);
    if (fd >= 0) close(fd);
    umask(old);
    unlink(p);
    CHECK(symlink(q, p) == 0, "symlink");
    CHECK(!kr_check_output(p, err, sizeof(err)) && strstr(err, "exists already"), "a dangling link, checked: %s", err);
    CHECK(kr_open_output(p, err, sizeof(err)) == -1 && strstr(err, "exists already") && lstat(q, &st) != 0, "a dangling link: %s", err);
    FILE *f = fopen(q, "w");
    if (f) { fputs("keep", f); fclose(f); }
    CHECK(kr_open_output(p, err, sizeof(err)) == -1 && stat(q, &st) == 0 && st.st_size == 4, "a link to a file: %s", err);
    unlink(p);
    unlink(q);
    snprintf(p, sizeof(p), "%s/no/r.txt", dir);
    CHECK(kr_open_output(p, err, sizeof(err)) == -1 && strstr(err, strerror(ENOENT)), "no directory: %s", err);
    CHECK(!kr_check_output(p, err, sizeof(err)) && strstr(err, strerror(ENOENT)), "no directory, checked: %s", err);
    CHECK(!kr_check_output("/", err, sizeof(err)) && strstr(err, "exists already"), "/: %s", err);
    kr_check_output("/karictl-report-not-there", err, sizeof(err));      /* (root may write there, others not) */
    snprintf(p, sizeof(p), "karictl-report-not-there.%d", (int)getpid());
    CHECK(kr_check_output(p, err, sizeof(err)) || access(".", W_OK) != 0, "the current directory: %s", err);
    rmdir(dir);
}

/* test_karictl_report --unknown WORD...: prints the words that are not in the vocabulary (tests/run_karictl_support_report_test.sh) */
int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--unknown") == 0) {
        kr_anon_t *a = kr_anon_new(false);
        if (!a) return 2;
        for (int i = 2; i < argc; i++) if (!kr_vocab_has(a, argv[i])) puts(argv[i]);
        kr_anon_free(a);
        return 0;
    }
    test_names();
    test_addresses();
    test_paths();
    test_text();
    test_secrets();
    test_no_secrets();
    test_syntax();
    test_large();
    test_file();
    printf("test_karictl_report: %d checks, %d failed\n", g_run, g_fail);
    return g_fail ? 1 : 0;
}
