/*
 * ctrl_forge.c - an attacker on the port of karidns-ctrl, for tests/run_ctrl_silence_test.sh (docs/kdctl1-spec.md 18.1).
 *
 *   ctrl_forge --to ADDR#PORT [--from ADDR[#PORT]] [--dir STATE --server NAME] [--wait MS] [--want N] CASE [ARGUMENT]
 *
 * With --dir it has the keys of an enrolled client (a copy of its state directory), so that every datagram gets as far into the server as an attacker with that key gets.  It never
 * writes to that directory.  --from: any address, also one that this host does not have (IP_BINDANY, root).  The last line of its output is
 *     sent=DATAGRAMS bytes=OCTETS back=DATAGRAMS back-bytes=OCTETS
 * What the server sends is judged by a packet capture, not by this program.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <sys/socket.h>
#include <time.h>

static long long f_send(int s, const void *d, unsigned long n, int fl);
#define send(a, b, c, d) f_send(a, b, c, d)
#include "../src/ctrld/ctrl_client.c"
#undef send

static struct { unsigned long sent, bytes, back, back_bytes; } G;
static struct sockaddr_storage g_to;
static socklen_t g_tolen;
static const char *g_from;
static ctl_addr_t g_addr;
static int g_sock = -1, g_wait = 300;
static unsigned long g_want;              /* no longer than until this many have come back; 0: the whole time */
static client_t g_cl;

static void die(const char *what) { fprintf(stderr, "ctrl_forge: %s: %s\n", what, strerror(errno)); exit(2); }

static socklen_t sock_addr(const char *text, struct sockaddr_storage *ss, ctl_addr_t *a) {
  char h[80];
  snprintf(h, sizeof(h), "%s", text);
  char *const p = strchr(h, '#');
  if (p) *p = '\0';
  const int port = p ? atoi(p + 1) : 0;
  memset(ss, 0, sizeof(*ss));
  memset(a, 0, sizeof(*a));
  a->port = (uint16_t)port;
  struct sockaddr_in *const v4 = (struct sockaddr_in *)(void *)ss;
  struct sockaddr_in6 *const v6 = (struct sockaddr_in6 *)(void *)ss;
  if (inet_pton(AF_INET, h, &v4->sin_addr) == 1) {
    v4->sin_family = AF_INET;
    v4->sin_port = htons((uint16_t)port);
    a->family = 4;
    memcpy(a->addr, &v4->sin_addr, 4);
    return sizeof(*v4);
  }
  if (inet_pton(AF_INET6, h, &v6->sin6_addr) != 1) die(text);
  v6->sin6_family = AF_INET6;
  v6->sin6_port = htons((uint16_t)port);
  a->family = 6;
  memcpy(a->addr, &v6->sin6_addr, 16);
  return sizeof(*v6);
}

/* a socket with this source; NULL: one of the host's own */
static int source(const char *from) {
  const int s = socket(g_to.ss_family, SOCK_DGRAM, 0), on = 1;
  if (s < 0) die("socket");
  if (from) {
    struct sockaddr_storage ss;
    ctl_addr_t a;
    const socklen_t l = sock_addr(from, &ss, &a);
    if (bind(s, (struct sockaddr *)&ss, l) != 0) {
      const int v6 = ss.ss_family == AF_INET6;
      if (setsockopt(s, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_BINDANY : IP_BINDANY, &on, sizeof(on)) != 0 || bind(s, (struct sockaddr *)&ss, l) != 0) die(from);
    }
  }
  return s;
}

static bool g_flood;                       /* as fast as it can: what the kernel loses does not matter there */
static void out(int s, const uint8_t *d, size_t n) {
  static unsigned n_out;
  if (!g_flood && ++n_out % 32 == 0) usleep(2000);     /* (the input queue of the loopback interface takes 256, and a loss there has no error) */
  for (int i = 0; i < 1000 && sendto(s, d, n, 0, (struct sockaddr *)&g_to, g_tolen) < 0; i++) {
    if (errno != ENOBUFS) break;           /* (a datagram that is too long, or an ICMP error of an earlier one) */
    usleep(1000);
  }
  G.sent++;
  G.bytes += n;
}

/* what comes back within ms; the socket stays open as long, so that no answer meets a closed port */
static void listen_for(int s, int ms) {
  uint8_t b[2000];
  struct pollfd p = { .fd = s, .events = POLLIN };
  const uint64_t end = cl_now().mono + (uint64_t)ms * 1000;
  for (;;) {
    const uint64_t now = cl_now().mono;
    if (now >= end || (g_want && G.back >= g_want) || poll(&p, 1, (int)((end - now) / 1000) + 1) <= 0) return;
    const ssize_t n = recv(s, b, sizeof(b), 0);
    if (n > 0) G.back++, G.back_bytes += (unsigned long)n;
  }
}

/* every datagram of the client code is kept: a session is opened by the code of karidns-ctrl itself */
static struct { size_t n; uint8_t d[CTL_DGRAM_MAX]; } g_kept[256];
static unsigned g_nkept;
static long long f_send(int s, const void *d, unsigned long n, int fl) {
  if (g_nkept < 256 && n <= CTL_DGRAM_MAX) {
    g_kept[g_nkept].n = n;
    memcpy(g_kept[g_nkept++].d, d, n);
  }
  G.sent++;
  G.bytes += n;
  return (send)(s, d, n, fl);
}

/* ==== a first message ==== */

typedef struct {
  int64_t shift;                           /* of the timestamp, in microseconds */
  void (*body)(uint8_t *b, int arg);       /* changes the body before it is signed */
  int arg;
  const char *context;                     /* of the signature */
  const ctl_sigkey_t *signer;
  bool break_sig;
  uint8_t locator_flip;
} how_t;

typedef struct { unsigned n; size_t len[CTL_FRAG_MAX]; uint8_t d[CTL_FRAG_MAX][CTL_DGRAM_MAX]; ctl_ftk_t ftk; } msg_t;

static ctl_sigkey_t g_server;

static void hs1(msg_t *m, const how_t *h) {
  static uint64_t last;
  uint8_t body[CTL_BODY_MAX], hdr[CTL_HDR_LEN], th[CTL_HASH_LEN], id[CTL_HSID_LEN], loc[CTL_LOCATOR_LEN];
  ctl_params_t p;
  ctl_eph_t e;
  client_t *const cl = &g_cl;
  uint64_t ts = cl_now().wall;
  if (ts <= last) ts = last + 1;
  last = ts;
  ts = (uint64_t)((int64_t)ts + h->shift);
  memset(m, 0, sizeof(*m));
  memset(body, 0, sizeof(body));
  memcpy(loc, cl->p.locator, sizeof(loc));
  if (ctl_ftk(cl->c, g_server.h, cl->own[0].h, loc, &m->ftk) != CTL_OK || ctl_rand(id, sizeof(id)) != CTL_OK || ctl_eph_new(cl->c, &e) != CTL_OK) die("crypto");
  loc[3] ^= h->locator_flip;
  ctl_hdr(hdr, CTL_HS1, ts, loc, id);
  memcpy(body, e.ek, CTL_EK_LEN);
  memcpy(body + CTL_OFF_X, e.x, CTL_X_LEN);
  ctl_params_default(&p, false, 77);
  ctl_params_put(body + CTL_OFF_REST, &p);
  if (h->body) h->body(body, h->arg);
  if (ctl_th1(cl->c, hdr, cl->own[0].h, g_server.h, body, th) != CTL_OK || ctl_sign(cl->c, h->signer ? h->signer : &cl->own[0], th, h->context ? h->context : CTL_CTX_HS1, body + CTL_HS1_OFF_SIG) != CTL_OK) die("crypto");
  if (h->break_sig) body[CTL_HS1_OFF_SIG + 100] ^= 1;
  m->n = ctl_frag_count(CTL_HS1);
  for (unsigned k = 0; k < m->n; k++) {
    const size_t n = ctl_frag_put(m->d[k], CTL_HS1, k, ts, loc, id, body);
    if (ctl_tag_put(cl->c, m->ftk.i2r, m->d[k], n) != CTL_OK) die("crypto");
    m->len[k] = n + CTL_TAG_LEN;
  }
  ctl_eph_free(&e);
}

static void send_msg(int s, const msg_t *m) { for (unsigned k = 0; k < m->n; k++) out(s, m->d[k], m->len[k]); }

/* again with a tag that is right */
static void retag(msg_t *m, unsigned k, uint8_t d[CTL_DGRAM_MAX], const uint8_t *from) {
  memcpy(d, from, CTL_DGRAM_MAX);
  if (ctl_tag_put(g_cl.c, m->ftk.i2r, d, m->len[k] - CTL_TAG_LEN) != CTL_OK) die("crypto");
}

/* bodies that only the owner of the key can send (B6) */
enum { BODIES = 14 };
static void bad_body(uint8_t *b, int arg) {
  static const uint8_t lead[] = { 0x02, 0x03, 0x06, 0x07, 0x00, 0x05 };
  uint8_t *const x = b + CTL_OFF_X, *const p = b + CTL_OFF_REST;
  if (arg < 6) x[0] = lead[arg];
  else if (arg == 6) memset(x, 0, CTL_X_LEN);
  else if (arg == 7) x[60] ^= 1;                                     /* not on the curve */
  else if (arg == 8) memset(x + 1, 0xff, 48);                        /* a coordinate >= p */
  else if (arg == 9) memset(b, 0xff, 384);                           /* ek_I with coefficients out of range */
  else if (arg == 10) memset(p, 0, 4);                               /* params: receiver_index 0 */
  else if (arg == 11) memset(p, 0xff, CTL_PARAMS_LEN);
  else if (arg == 12) b[CTL_HS1_OFF_PAD] = 1;
  else b[CTL_HS1_LEN - 1] = 0x80;
}

/* ==== without any key ==== */

static void probes(int s) {
#define P(x) { x, sizeof(x) - 1 }
  static const struct { const char *d; size_t n; } T[] = {
    P("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07""example\x03""com\x00\x00\x01\x00\x01"),                                                   /* DNS */
    P("\x00\x06\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04""bind\x00\x00\x10\x00\x03"), P("\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00"),    /* nmap: DNSVersionBindReq, DNSStatusRequest */
    P("\x16\xfe\xff\x00\x00\x00\x00\x00\x00\x00\x00\x00\x36\x01\x00\x00\x2a\x00\x00\x00\x00\x00\x00\x00\x2a\xfe\xfd"),                                       /* DTLS ClientHello */
    P("\xc0\x00\x00\x00\x01\x08\x01\x02\x03\x04\x05\x06\x07\x08\x00\x00\x44\x9e"), P("\xc0\x0a\x0a\x0a\x0a\x08\x01\x02\x03\x04\x05\x06\x07\x08\x00"),         /* QUIC Initial, a version to negotiate */
    P("\x01\x00\x00\x00\x11\x22\x33\x44"), P("\xe3\x00\x04\xfa\x00\x01\x00\x00\x00\x01"), P("\x30\x26\x02\x01\x01\x04\x06public\xa0\x19"),                  /* WireGuard, NTP, SNMP */
    P("OPTIONS sip:nm SIP/2.0\r\n\r\n"), P("\r\n\r\n"), P("help\r\n\r\n"), P("GET / HTTP/1.0\r\n\r\n"), P("\x00\x01\x00\x00\x21\x12\xa4\x42"),                 /* SIP, GenericLines, Help, HTTP, STUN */
    P("\x80\x00\x00\x28\x72\xfe\x1d\x13\x00\x00\x00\x00\x00\x00\x00\x02"), P("\x00"), P(""), P("M-SEARCH * HTTP/1.1\r\n\r\n"), P("KDCTL"), P("\x01\x01"),       /* RPC, an empty one, SSDP, ... */
  };
#undef P
  uint8_t d[1500];
  for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
    out(s, (const uint8_t *)T[i].d, T[i].n);
    memset(d, 0, sizeof(d));               /* and filled up to the lengths of real first packets */
    memcpy(d, T[i].d, T[i].n);
    out(s, d, 148);
    out(s, d, 1200);
  }
}

static void rnd(uint8_t *d, size_t n) { arc4random_buf(d, n); }

/* a header that is right as far as nobody needs a key for it */
static void junk(uint8_t d[CTL_DGRAM_MAX], const uint8_t *locator) {
  uint8_t body[CTL_BODY_MAX], loc[CTL_LOCATOR_LEN], id[CTL_HSID_LEN];
  rnd(body, sizeof(body));
  rnd(loc, sizeof(loc));
  rnd(id, sizeof(id));
  (void)ctl_frag_put(d, CTL_HS1, arc4random_uniform(6), cl_now().wall, locator ? locator : loc, id, body);
  rnd(d + CTL_DGRAM_MAX - CTL_TAG_LEN, CTL_TAG_LEN);
}

/* ==== a real session ==== */

static void session(const char *line_end) {
  char b[100];
  client_t *const cl = &g_cl;
  (void)line_end;
  cl->end = cl_now().mono + 5 * CTL_SEC;
  if (cl_connect(cl) != CL_OK || cl_session(cl) != CL_OK) { printf("no session\n"); fflush(stdout); return; }
  printf("up\n");
  fflush(stdout);
  while (fgets(b, sizeof(b), stdin)) {
    if (strncmp(b, "hello", 5) == 0) {
      cl->end = cl_now().mono + 3 * CTL_SEC;
      printf(cl->up && cl_hello(cl) == CL_OK ? "answer\n" : "none\n");
    } else if (strncmp(b, "replay", 6) == 0) {          /* D5: every datagram once more, also from elsewhere */
      const unsigned n = g_nkept;
      for (unsigned i = 0; i < n; i++) out(g_sock, g_kept[i].d, g_kept[i].n);
      printf("replayed %u\n", n);
    } else if (strncmp(b, "forge ", 6) == 0) {          /* C7: false DATA for this session, from its own address and from elsewhere */
      uint8_t d[200];
      const int n = atoi(b + 6);
      for (int i = 0; i < n; i++) {
        rnd(d, sizeof(d));
        ctl_data_hdr_put(d, cl->s.peer_index, 1000 + (uint64_t)i);
        if (i & 1) out(g_sock, d, sizeof(d));
        else if ((send)(cl->sock, d, sizeof(d), 0) > 0) G.sent++, G.bytes += sizeof(d);
      }
      printf("forged %d\n", n);
    } else if (strncmp(b, "quit", 4) == 0) {            /* without CLOSE: as a client that is gone */
      cl->up = false;
      break;
    }
    fflush(stdout);
  }
}

/* EN1 for a code; how: 0 as it is, 1 with another key, 2 with a name that has control characters */
static void nowhere(void *arg, const ctl_addr_t *to, const ctl_addr_t *from, const uint8_t *d, size_t len) { (void)arg; (void)to; (void)from; out(g_sock, d, len); }
static int no_save(void *arg, uint64_t ts, uint64_t *mono) { (void)arg; (void)ts; (void)mono; return CTL_OK; }
static void enroll(const char *code, bool other) {
  static ctl_init_t i;
  static ctl_sigkey_t k;
  uint8_t seed[CTL_SIGSEED_LEN], d[2000];
  uint64_t ahead;
  rnd(seed, sizeof(seed));
  if (ctl_sig_from_seed(g_cl.c, seed, &k) != CTL_OK || ctl_init_enroll(&i, g_cl.c, other ? &k : &g_cl.own[0], code, "forged") != CTL_OK) die("this code is not one");
  i.send = nowhere;
  i.save_last_sent = no_save;
  i.remote = g_addr;
  if (ctl_init_tick(&i, cl_now(), &ahead) != CTL_OK) die("EN1");
  struct pollfd p = { .fd = g_sock, .events = POLLIN };
  while (poll(&p, 1, g_wait) == 1) {
    const ssize_t n = recv(g_sock, d, sizeof(d), 0);
    if (n <= 0) continue;
    G.back++, G.back_bytes += (unsigned long)n;
    if (ctl_init_datagram(&i, cl_now(), &g_addr, d, (size_t)n) == 1) printf("EN2 is genuine\n");
  }
}

/* ==== the cases ==== */

static void save(const char *file, const msg_t *m) {
  FILE *const f = fopen(file, "w");
  if (!f || fwrite(m, sizeof(*m), 1, f) != 1 || fclose(f) != 0) die(file);
}
static void load(const char *file, msg_t *m) {
  FILE *const f = fopen(file, "r");
  if (!f || fread(m, sizeof(*m), 1, f) != 1) die(file);
  fclose(f);
}

int main(int argc, char **argv) {
  static msg_t m;
  static uint8_t d[CTL_DGRAM_MAX + 400];
  const char *dir = NULL, *server = NULL;
  int i = 1;
  for (; i + 1 < argc && strncmp(argv[i], "--", 2) == 0; i += 2) {
    if (strcmp(argv[i], "--to") == 0) g_tolen = sock_addr(argv[i + 1], &g_to, &g_addr);
    else if (strcmp(argv[i], "--from") == 0) g_from = argv[i + 1];
    else if (strcmp(argv[i], "--dir") == 0) dir = argv[i + 1];
    else if (strcmp(argv[i], "--server") == 0) server = argv[i + 1];
    else if (strcmp(argv[i], "--wait") == 0) g_wait = atoi(argv[i + 1]);
    else if (strcmp(argv[i], "--want") == 0) g_want = strtoul(argv[i + 1], NULL, 10);
  }
  if (!g_tolen || i >= argc) { fprintf(stderr, "usage: see the head of tests/ctrl_forge.c\n"); return 2; }
  const char *const what = argv[i], *const arg = i + 1 < argc ? argv[i + 1] : "";
  const int num = atoi(arg);
#define IS(x) (strcmp(what, x) == 0)
  if (dir) {
    if (cl_open(&g_cl, dir, 5) != CL_OK || cl_key_load(&g_cl, false) != CL_OK || cl_profile_disk(&g_cl, server) != CL_OK || ctl_sig_from_pub(g_cl.c, g_cl.p.pk, &g_server) != CTL_OK) return 2;
    g_cl.p.addr = g_addr;
  }
  signal(SIGPIPE, SIG_IGN);
  const int s = g_sock = source(g_from);
  g_flood = IS("junk") || IS("tags") || IS("race");
  if (IS("probes")) probes(s);
  else if (IS("lengths_plain")) {          /* A1: nothing but noise */
    for (int n = 0; n <= 1500; n++) { rnd(d, sizeof(d)); out(s, d, (size_t)n); }
    rnd(d, sizeof(d));
    out(s, d, 1);
  } else if (IS("lengths_real")) {         /* B1: the first octets of a real datagram, for a locator that nobody has */
    for (int n = 0; n <= 1500; n += 3) { rnd(d, sizeof(d)); junk(d, NULL); out(s, d, (size_t)n); }
  } else if (IS("junk") || IS("tags")) {   /* C4: NUMBER datagrams that differ from real ones in the locator / in the tag only */
    for (int n = 0; n < num; n++) { junk(d, IS("tags") ? g_cl.p.locator : NULL); out(s, d, CTL_DGRAM_MAX); if (n % 50 == 49) usleep(1000); }
  } else if (IS("good") || IS("save")) {   /* a genuine first message, once; nothing confirms the answer */
    hs1(&m, &(how_t){ 0 });
    if (IS("save")) save(arg, &m);
    send_msg(s, &m);
  } else if (IS("replay")) {
    load(arg, &m);
    send_msg(s, &m);
  } else if (IS("keep")) {                 /* D6: made and not sent */
    hs1(&m, &(how_t){ 0 });
    save(arg, &m);
  } else if (IS("header")) {               /* B1: each octet of the header, with a tag that is right; every wrong length */
    hs1(&m, &(how_t){ 0 });
    for (int o = 0; o < 32; o++) {          /* (the 16 octets after these are the id of the attempt: any is right) */
      if (o >= 8 && o < 16) continue;      /* (the timestamp: another one is right too, or is a case of its own) */
      uint8_t f[CTL_DGRAM_MAX];
      memcpy(f, m.d[0], sizeof(f));
      f[o] ^= (uint8_t)(o < 8 ? 0xff : 0x01);
      retag(&m, 0, d, f);
      out(s, d, CTL_DGRAM_MAX);
    }
    for (size_t n = 0; n <= CTL_DGRAM_RX_MAX; n += 7) if (n != CTL_DGRAM_MAX) { memset(d, 0, sizeof(d)); memcpy(d, m.d[1], CTL_DGRAM_MAX); out(s, d, n); }
  } else if (IS("tag")) {
    hs1(&m, &(how_t){ 0 });
    for (unsigned k = 0; k < m.n; k++) m.d[k][m.len[k] - 1] ^= 1;
    send_msg(s, &m);
  } else if (IS("locator")) {
    hs1(&m, &(how_t){ .locator_flip = 1 });
    send_msg(s, &m);
  } else if (IS("time")) {                 /* ARGUMENT seconds beside the clock */
    hs1(&m, &(how_t){ .shift = (int64_t)num * 1000000 });
    send_msg(s, &m);
  } else if (IS("part")) {                 /* B4 */
    hs1(&m, &(how_t){ 0 });
    for (unsigned k = 0; k + 1 < m.n; k++) out(s, m.d[k], m.len[k]);
  } else if (IS("copies")) {               /* B3: each fragment, then the same one with other contents and a tag that is right; one answer */
    hs1(&m, &(how_t){ 0 });
    for (unsigned k = 0; k < m.n; k++) {
      uint8_t f[CTL_DGRAM_MAX];
      out(s, m.d[k], m.len[k]);
      out(s, m.d[k], m.len[k]);
      memcpy(f, m.d[k], sizeof(f));
      f[CTL_FRAG_HDR + 7] ^= 1;
      retag(&m, k, d, f);
      out(s, d, m.len[k]);
    }
  } else if (IS("order")) {                /* B5: backwards, three of them lost and sent later */
    hs1(&m, &(how_t){ 0 });
    for (unsigned k = m.n; k-- > 0;) if (k & 1) out(s, m.d[k], m.len[k]);
    usleep(300000);
    for (unsigned k = m.n; k-- > 0;) out(s, m.d[k], m.len[k]);
  } else if (IS("race")) {                 /* D8: every fragment from ARGUMENT other addresses too, before and after */
    int t[64];
    hs1(&m, &(how_t){ 0 });
    for (int n = 0; n < num && n < 64; n++) { char a[40]; snprintf(a, sizeof(a), "127.9.0.%d#4000", n + 1); t[n] = source(a); }
    for (unsigned k = 0; k < m.n; k++) {
      for (int n = 0; n < num / 2; n++) out(t[n], m.d[k], m.len[k]);
      out(s, m.d[k], m.len[k]);
      for (int n = num / 2; n < num; n++) out(t[n], m.d[k], m.len[k]);
    }
  } else if (IS("body")) {                 /* B6: the ARGUMENT-th wrong body, all under a genuine signature */
    if (num >= BODIES) { printf("no more\n"); return 3; }
    hs1(&m, &(how_t){ .body = bad_body, .arg = num });
    send_msg(s, &m);
  } else if (IS("sig") || IS("context") || IS("stranger")) {         /* C2, E1: ARGUMENT messages whose signature is false, of another use, of another key */
    static ctl_sigkey_t k;
    uint8_t seed[CTL_SIGSEED_LEN];
    rnd(seed, sizeof(seed));
    if (ctl_sig_from_seed(g_cl.c, seed, &k) != CTL_OK) die("crypto");
    for (int n = 0; n < (num ? num : 1); n++) {
      hs1(&m, &(how_t){ .break_sig = IS("sig"), .context = IS("context") ? CTL_CTX_EN1 : NULL, .signer = IS("stranger") ? &k : NULL });
      send_msg(s, &m);
    }
  } else if (IS("slots")) {                /* C1: ARGUMENT single fragments with right tags, each of an attempt of its own and from an address of its own */
    hs1(&m, &(how_t){ 0 });
    for (int n = 0; n < num; n++) {
      uint8_t f[CTL_DGRAM_MAX];
      char a[40];
      snprintf(a, sizeof(a), "127.%d.%d.%d#4000", 10 + (n >> 16), (n >> 8) & 255, n & 255);
      memcpy(f, m.d[0], sizeof(f));
      rnd(f + 32, CTL_HSID_LEN);
      retag(&m, 0, d, f);
      const int t = source(a);
      out(t, d, m.len[0]);
      close(t);
    }
  } else if (IS("data")) {                 /* DATA for sessions that nobody has */
    for (int n = 0; n < num; n++) { rnd(d, 600); ctl_data_hdr_put(d, arc4random(), arc4random()); out(s, d, 600); }
  } else if (IS("enroll") || IS("enroll-other")) enroll(arg, IS("enroll-other"));
  else if (IS("session")) session(arg);
  else { fprintf(stderr, "ctrl_forge: unknown case %s\n", what); return 2; }
  listen_for(s, g_wait);
  printf("sent=%lu bytes=%lu back=%lu back-bytes=%lu\n", G.sent, G.bytes, G.back, G.back_bytes);
  return 0;
}
