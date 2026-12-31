/*
 * test_karictl_remote.c - `karictl remote ...` (tools/admin/karictl_remote.c) against an admin socket played by this test and a terminal that is a pty.
 *
 * Every command runs in a child, because its output and its exit status are what is checked.  The real daemon behind the socket is tests/run_ctrl_test.sh.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <sys/wait.h>

#include "../tools/admin/karictl_remote.c"

static int g_checks, g_fails;
#define CHECK(c) do { g_checks++; if (!(c)) { g_fails++; printf("  [FAIL] %s:%d: %s\n", __func__, __LINE__, #c); } } while (0)

static char g_dir[] = "/tmp/karictl-remote.XXXXXX", g_sock[64], g_out[64], g_text[20000];
static int g_listen = -1, g_ptm = -1;
static pid_t g_pid;

#define FPR "0123456789abcdef0123456789abcdef"
#define FPR_SHOWN "0123 4567 89ab cdef 0123 4567 89ab cdef"

/* karictl remote ARGS... in a child; the words are split at spaces, '_' in a word is a space, '~' is an empty word */
static void start(const char *args) {
  char b[400], *av[24];
  int n = 0;
  snprintf(b, sizeof(b), "%s", args);
  for (char *p = strtok(b, " "); p; p = strtok(NULL, " ")) {
    for (char *q = p; *q; q++) if (*q == '_') *q = ' ';
    av[n++] = strcmp(p, "~") == 0 ? p + 1 : p;
  }
  av[n] = NULL;
  fflush(NULL);
  g_pid = fork();
  if (g_pid == 0) {
    close(g_listen);
    close(g_ptm);                          /* (a terminal is gone when nobody has its other side) */
    if (!freopen(g_out, "w", stdout) || dup2(fileno(stdout), 2) < 0) exit(99);
    exit(karictl_remote(g_sock, 1, n, av));
  }
}

/* its exit status; what it wrote is in g_text */
static int ended(void) {
  int st = 0;
  waitpid(g_pid, &st, 0);
  const int fd = open(g_out, O_RDONLY);
  const ssize_t n = fd >= 0 ? read(fd, g_text, sizeof(g_text) - 1) : 0;
  if (fd >= 0) close(fd);
  g_text[n > 0 ? n : 0] = '\0';
  return WIFEXITED(st) ? WEXITSTATUS(st) : 100 + WTERMSIG(st);
}

/* the daemon: takes the connection and its first line */
static int g_conn = -1;
static const char *taken(void) {
  static char b[CTRL_ADMIN_LINE_MAX + 1];
  size_t n = 0;
  struct pollfd p = { .fd = g_listen, .events = POLLIN };
  if (g_conn < 0) {
    if (poll(&p, 1, 5000) != 1) return "(nobody came)";
    g_conn = accept(g_listen, NULL, NULL);
  }
  p.fd = g_conn;
  while (n < sizeof(b) - 1 && poll(&p, 1, 5000) == 1 && read(g_conn, b + n, 1) == 1 && b[n] != '\n') n++;
  b[n] = '\0';
  return b;
}
static void say(const char *t) { (void)!write(g_conn, t, strlen(t)); }
static void hang_up(void) { if (g_conn >= 0) close(g_conn); g_conn = -1; }

/* a command, what must arrive, the answer, the status and a part of the output */
static void one(const char *args, const char *line, const char *answer, int rc, const char *shown) {
  start(args);
  const char *const got = taken();
  g_checks++;
  if (strcmp(got, line) != 0) { g_fails++; printf("  [FAIL] %s: sent '%s', not '%s'\n", args, got, line); }
  say(answer);
  hang_up();
  const int r = ended();
  g_checks++;
  if (r != rc || !strstr(g_text, shown)) { g_fails++; printf("  [FAIL] %s: status %d, '%s'\n", args, r, g_text); }
}

/* what appears on the terminal within 5 s, until `text` is there */
static bool on_terminal(const char *text, char *b, size_t cap) {
  size_t n = 0;
  while (n < cap - 1) {
    struct timeval t = { 5, 0 };
    fd_set in;                             /* (poll() does not take a terminal on macOS) */
    FD_ZERO(&in);
    FD_SET(g_ptm, &in);
    if (select(g_ptm + 1, &in, NULL, NULL, &t) != 1) break;
    const ssize_t k = read(g_ptm, b + n, cap - 1 - n);
    if (k <= 0) break;
    n += (size_t)k;
    b[n] = '\0';
    if (strstr(b, text)) return true;
  }
  return false;
}

#define V CTRL_ADMIN_VERSION " "

static void wrong_arguments(void) {
  printf("[TEST] arguments that are refused before anything is sent\n");
  static const char *const A[][2] = {
    { "", "a command is needed" }, { "nonsense", "a command is needed" }, { "peers x", "no arguments" }, { "show x", "no arguments" }, { "cancel x", "no arguments" },
    { "revoke", "one NAME" }, { "revoke a b", "one NAME" }, { "revoke --force", "one NAME" }, { "revoke ~", "one NAME" }, { "remove", "one NAME" }, { "remove a b", "one NAME" }, { "reset-clock a", "a command is needed" },
    { "approve a", "whole fingerprint" }, { "approve a 0123", "whole fingerprint" }, { "approve a " FPR "0", "whole fingerprint" }, { "approve a x123456789abcdef0123456789abcdef", "whole fingerprint" }, { "approve ~ " FPR, "whole fingerprint" },
    { "rotate", "needs --server-key" }, { "rotate --finish", "needs --server-key" }, { "rotate --server-key --force", "--force belongs to --finish" }, { "rotate --server-key --finish --drop-pending", "--drop-pending belongs" },
    { "rotate --server-key --server-key", "given twice" }, { "rotate --server-key=1", "has no value" }, { "rotate --server", "unknown option" }, { "rotate x", "unknown option" },
    { "enroll", "needs --name" }, { "enroll --name", "needs a value" }, { "enroll --name=", "needs a value" }, { "enroll --name a --name b", "given twice" }, { "enroll a", "unknown option" }, { "enroll --name a --yes", "unknown option" },
    { "enroll --name a --minutes 0", "1 to 10" }, { "enroll --name a --minutes 11", "1 to 10" }, { "enroll --name a --minutes 5m", "1 to 10" }, { "enroll --name a --minutes x", "1 to 10" },
    { "enroll --name a --expect-fingerprint 0123", "not a fingerprint" }, { "enroll --name a --expect-fingerprint " FPR " --pubkey x", "give one of them" },
    { "enroll --name a --pubkey /no/such/file", "No such file" }, { "enroll --name a --pubkey /dev/null", "not a public key" }, { "enroll --name a --pubkey /dev/zero", "not a public key" },
  };
  struct pollfd p = { .fd = g_listen, .events = POLLIN };
  for (size_t i = 0; i < sizeof(A) / sizeof(A[0]); i++) {
    start(A[i][0]);
    const int r = ended();
    g_checks++;
    if (r != 2 || !strstr(g_text, A[i][1]) || poll(&p, 1, 0) != 0) { g_fails++; printf("  [FAIL] remote %s: status %d, '%s'\n", A[i][0], r, g_text); }
  }
}

static void one_answer(void) {
  char want[600];
  printf("[TEST] commands with one answer\n");
  one("cancel", V "cancel", "OK the window is closed\n", 0, "the window is closed\n");
  one("revoke mon", V "revoke name=mon", "ERROR state cannot write the peers\n", 1, "karictl: cannot write the peers\n");
  one("revoke a%b_c\x01\xff", V "revoke name=a%25b%20c%01%FF", "OK end\n", 0, "");
  CHECK(strcmp(g_text, "") == 0);
  one("remove mon", V "remove name=mon", "ERROR x\n", 1, "karictl: x\n");
  one("rotate --server-key", V "rotate server-key=1", "OK a\n", 0, "a\n");
  one("rotate --server-key --drop-pending", V "rotate server-key=1 drop-pending=1", "OK a\n", 0, "a\n");
  one("rotate --finish --server-key", V "rotate server-key=1 finish=1", "OK a\n", 0, "a\n");
  one("rotate --finish --server-key --force", V "rotate server-key=1 finish=1 force=1", "OK a\n", 0, "a\n");
  snprintf(want, sizeof(want), V "approve name=mon fpr=%s", FPR);
  one("approve mon " FPR, want, "OK a\n", 0, "a\n");
  one("approve mon 0123_4567_89AB_CDEF:0123_4567_89ab_cdef", want, "OK a\n", 0, "a\n");
  one("show", V "show", "ROW item=name value=x\nROW item=drop.rate value=17\nOK end\n", 0, "name                     x\ndrop.rate                17\n");
  one("revoke mon", V "revoke name=mon", "ROW running=reload\nOK revoked\n", 0, "Accepted by the DNS process before, and not recalled: reload\nrevoked\n");
  one("peers", V "peers", "ROW name=a rights=read,notify key=" FPR " new-key=- last=- out-until=- sessions=0 server-key=current\nROW name=b rights=read key=" FPR " new-key=" FPR " last=2026-01-02T03:04:05Z out-until=2026-01-02T04:05:06Z sessions=2 server-key=not-confirmed\nOK end\n", 0,
      "a\n  rights         read,notify\n  key            " FPR_SHOWN "\n  last handshake never\n  sessions       0\nb\n  rights         read\n  key            " FPR_SHOWN "\n  new key        " FPR_SHOWN "  (not used yet)\n"
      "  last handshake 2026-01-02T03:04:05Z\n  out until      2026-01-02T04:05:06Z  (a clock was ahead, or the replay record is being recovered)\n  sessions       2\n  new server key not-confirmed\n");
#define F(state, asked, right, n, in) "ROW peer=leaf feed=all state=" state " asked=" asked " right=" right " fetches=" n " enrolled=" in "\n"
  one("feeds", V "feeds", F("ok", "9", "0", "0", "yes") F("ok", "119", "0", "0", "yes") "OK end\n", 0, "peer  leaf             ok       has the present list of 'all', asked 9 s ago\npeer  leaf             ok       has the present list of 'all', asked 119 s ago\n");
  one("feeds", V "feeds", F("behind", "3", "120", "1", "yes") F("ok", "9", "0", "0", "yes") "OK end\n", 1, "peer  leaf             behind   does not have the present list of 'all', the one before it had 2 min ago, transfers: 1\npeer  leaf             ok       has the present list");
  one("feeds", V "feeds", F("behind", "3", "-", "0", "yes") "OK end\n", 1, "peer  leaf             behind   does not have the list of 'all' yet\n");
  one("feeds", V "feeds", F("silent", "7200", "9000", "0", "yes") F("silent", "172800", "-", "0", "yes") "OK end\n", 1, "peer  leaf             silent   asked for 'all' 2 h ago, and not since then\npeer  leaf             silent   asked for 'all' 2 days ago, and not since then\n");
  one("feeds", V "feeds", F("never", "-", "-", "0", "yes") F("never", "-", "-", "0", "no") "OK end\n", 1, "peer  leaf             never    has not asked for 'all' since karidns-ctrl was started\npeer  leaf             never    is in the peers of 'all', and is no peer of this server: enroll it\n");
  one("feeds", V "feeds", F("no-list", "4", "-", "0", "yes") "OK end\n", 1, "peer  leaf             no list  there is no whole list of 'all' for it yet\n");
  one("feeds", V "feeds", "OK end\n", 0, "this server gives no feed (publish-feed)\n");
  one("peers", V "peers", "OK end\n", 0, "");
  printf("[TEST] answers that are not right, and none\n");
  one("show", V "show", "ROW item=name value=\x1b[2J\x07\x9b\nOK end\n", 0, "?[2J??\n");
  CHECK(!strchr(g_text, 0x1b) && !strchr(g_text, 7) && !strchr(g_text, 0x9b));
  one("show", V "show", "HELLO\n", 1, "not known: HELLO");
  one("show", V "show", "ROW item=a value=b\n", 1, "not known whether this was done");
  one("show", V "show", "", 1, "ended without an answer");
  one("show", V "show", "OK en", 1, "ended without an answer");
  start("show");                                  /* a daemon that says nothing: -t */
  (void)taken();
  CHECK(ended() == 1 && strstr(g_text, "without an answer"));
  hang_up();
  static char big[CTRL_ADMIN_LINE_MAX + 100];     /* a line without an end */
  memset(big, 'x', sizeof(big) - 1);
  start("show");
  (void)taken();
  signal(SIGPIPE, SIG_IGN);
  say(big);
  CHECK(ended() == 1 && strstr(g_text, "without an answer"));
  hang_up();
}

static void enrollment(void) {
  char b[2000], want[600];
  static const struct { const char *typed, *sent; int rc; } T[] = { { "y\n", "APPROVE " FPR, 0 }, { "yes\n", "APPROVE " FPR, 0 }, { "\n", "REJECT", 1 }, { "n\n", "REJECT", 1 }, { "Y es\n", "REJECT", 1 }, { "yesterday\n", "REJECT", 1 }, { "\x04", "REJECT", 1 } };
#define PEND "PENDING name=mon from=192.0.2.7 port=4711 suggested=laptop fpr=" FPR "\n"
  printf("[TEST] enrollment: the code, the question on the terminal, what is a yes\n");
  for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
    start("enroll --name mon");
    CHECK(strcmp(taken(), V "enroll minutes=10 name=mon allow=read") == 0);
    say("CODE ABCD EFGH\n" PEND);
    CHECK(on_terminal("[y/N] ", b, sizeof(b)) && strstr(b, "the peer 'mon'") && strstr(b, "192.0.2.7 port 4711") && strstr(b, "laptop") && strstr(b, "fingerprint: " FPR_SHOWN));
    (void)!write(g_ptm, T[i].typed, strlen(T[i].typed));
    CHECK(strcmp(taken(), T[i].sent) == 0);
    say(T[i].rc ? "ERROR rejected not enrolled\n" : "OK enrolled mon\n");
    hang_up();
    CHECK(ended() == T[i].rc && strstr(g_text, "within 10 minutes:\n\n  ABCD EFGH\n") && strstr(g_text, T[i].rc ? "karictl: not enrolled" : "enrolled mon"));
    CHECK(!strstr(g_text, "Approve?"));           /* the question is not in the output */
  }
  printf("[TEST] the window ends while the question stands, before anybody came, or is not opened\n");
  start("enroll --name mon --minutes 1 --allow read,notify");
  CHECK(strcmp(taken(), V "enroll minutes=1 name=mon allow=read,notify") == 0);
  say("CODE A\n" PEND);
  CHECK(on_terminal("[y/N] ", b, sizeof(b)));
  say("ERROR window the time is over\n");
  CHECK(ended() == 1 && strstr(g_text, "the time is over") && strstr(g_text, "within 1 minute:"));
  hang_up();
  one("enroll --name mon", V "enroll minutes=10 name=mon allow=read", "CODE A\nERROR window the time is over\n", 1, "the time is over");
  one("enroll --name mon", V "enroll minutes=10 name=mon allow=read", "ERROR name a peer has this name\n", 1, "karictl: a peer has this name");
  CHECK(!strstr(g_text, "Enrollment code"));
  one("enroll --name mon", V "enroll minutes=10 name=mon allow=read", "", 1, "without an answer");
  one("enroll --name mon", V "enroll minutes=10 name=mon allow=read", "CODE A\n", 1, "without an answer");
  printf("[TEST] a key given in advance needs no terminal\n");
  const char *const tty = g_remote_tty;
  g_remote_tty = "/no/such/terminal";
  one("enroll --name mon --expect-fingerprint=0123_4567_89AB_CDEF_0123_4567_89ab_cdef", V "enroll minutes=10 name=mon allow=read fpr=" FPR, "CODE A\nOK enrolled mon\n", 0, "enrolled mon");
  char p[100];
  static char key[PUBKEY_LEN], line[CTRL_ADMIN_LINE_MAX];
  snprintf(p, sizeof(p), "%s/k.pub", g_dir);
  for (size_t i = 0; i < sizeof(key); i++) key[i] = (char)(i * 7);
  int fd = open(p, O_WRONLY | O_CREAT, 0600);
  CHECK(write(fd, key, sizeof(key)) == (ssize_t)sizeof(key));
  close(fd);
  size_t n = (size_t)snprintf(line, sizeof(line), V "enroll minutes=10 name=mon allow=read pubkey=");
  for (size_t i = 0; i < sizeof(key); i++) n += (size_t)snprintf(line + n, sizeof(line) - n, "%02x", (unsigned char)key[i]);
  snprintf(want, sizeof(want), "enroll --name mon --pubkey %s", p);
  one(want, line, "CODE A\nOK enrolled mon\n", 0, "enrolled mon");
  CHECK(truncate(p, PUBKEY_LEN - 1) == 0);
  start(want);
  CHECK(ended() == 2 && strstr(g_text, "not a public key"));
  start("enroll --name mon");
  struct pollfd q = { .fd = g_listen, .events = POLLIN };
  CHECK(ended() == 2 && strstr(g_text, "no terminal to ask") && poll(&q, 1, 0) == 0);
  g_remote_tty = tty;
}

/* what is typed before the question is no answer to it; and the notes of the daemon */
static void before_the_question(void) {
  char b[2000];
  printf("[TEST] an answer typed ahead, and notes\n");
  start("enroll --name mon --allow read,reload");
  (void)taken();
  say("NOTE the ceiling \x1b[1m\nCODE A\n");
  CHECK(write(g_ptm, "y\n", 2) == 2);
  usleep(300000);
  say("NOTE its key was revoked\n" PEND);
  CHECK(on_terminal("[y/N] ", b, sizeof(b)));
  struct pollfd p = { .fd = g_conn, .events = POLLIN };
  CHECK(poll(&p, 1, 700) == 0);                   /* nobody has answered yet */
  (void)!write(g_ptm, "n\n", 2);
  CHECK(strcmp(taken(), "REJECT") == 0);
  say("ERROR rejected not enrolled\n");
  hang_up();
  CHECK(ended() == 1 && strstr(g_text, "note: the ceiling ?[1m\n") && strstr(g_text, "note: its key was revoked\n"));
}

/* the terminal is gone while the question stands: that is no answer, and nothing is sent.  Also when SIGHUP was ignored, as under nohup */
static void lost_terminal(void) {
  char b[2000];
  const char *const tty = g_remote_tty;
  const int ptm = g_ptm;
  static char name[100];
  printf("[TEST] a terminal that is lost\n");
  for (int i = 0; i < 4; i++) {
    g_ptm = posix_openpt(O_RDWR | O_NOCTTY);
    CHECK(g_ptm >= 0 && grantpt(g_ptm) == 0 && unlockpt(g_ptm) == 0);
    snprintf(name, sizeof(name), "%s", ptsname(g_ptm));
    g_remote_tty = name;
    signal(SIGHUP, SIG_IGN);
    start("enroll --name mon");
    signal(SIGHUP, SIG_DFL);
    (void)taken();
    say("CODE A\n" PEND);
    CHECK(on_terminal("[y/N] ", b, sizeof(b)));
    if (i == 0) CHECK(kill(g_pid, SIGHUP) == 0);
    else if (i == 1) close(g_ptm);
    else CHECK(write(g_ptm, "\x04\x04\x04", i == 2 ? 1 : 3) == (i == 2 ? 1 : 3));      /* (^D is an answer: a no, also when it is typed again and again) */
    CHECK(strcmp(taken(), i >= 2 ? "REJECT" : "") == 0);
    if (i >= 2) say("ERROR rejected not enrolled\n");
    hang_up();
    const int rc = ended(), want = i == 0 ? 100 + SIGHUP : 1;
    if (rc != want) printf("  %d: status %d, not %d: %s\n", i, rc, want, g_text);
    CHECK(rc == want && (i != 1 || strstr(g_text, "the terminal is gone.  The enrollment waits for `karictl remote approve mon FPR`")));
    if (i != 1) close(g_ptm);
  }
  g_ptm = ptm;
  g_remote_tty = tty;
}

static void no_socket(void) {
  char keep[64];
  printf("[TEST] no daemon\n");
  snprintf(keep, sizeof(keep), "%s", g_sock);
  snprintf(g_sock, sizeof(g_sock), "%s/no", g_dir);
  start("show");
  CHECK(ended() == 2 && strstr(g_text, "is remote-control in karidns.conf"));
  start("enroll --name a --expect-fingerprint " FPR);
  CHECK(ended() == 2 && strstr(g_text, "cannot connect"));
  snprintf(g_sock, sizeof(g_sock), "%s", keep);
  char lng[200];
  memset(lng, 'x', sizeof(lng) - 1);
  lng[sizeof(lng) - 1] = '\0';
  CHECK(remote_connect(lng) == -1);
  FILE *const f = fopen(g_out, "w");
  karictl_remote_usage(f);
  fclose(f);
  start("cancel");
  (void)taken(); say("OK end\n"); hang_up();
  CHECK(ended() == 0);
}

int main(void) {
  printf("Running tests of karictl remote...\n");
  if (!mkdtemp(g_dir)) return 1;
  snprintf(g_sock, sizeof(g_sock), "%s/s", g_dir);
  snprintf(g_out, sizeof(g_out), "%s/out", g_dir);
  struct sockaddr_un un = { .sun_family = AF_UNIX };
  snprintf(un.sun_path, sizeof(un.sun_path), "%s", g_sock);
  g_listen = socket(AF_UNIX, SOCK_STREAM, 0);
  if (bind(g_listen, (struct sockaddr *)&un, sizeof(un)) != 0 || listen(g_listen, 4) != 0) return 1;
  g_ptm = posix_openpt(O_RDWR | O_NOCTTY);
  if (g_ptm < 0 || grantpt(g_ptm) != 0 || unlockpt(g_ptm) != 0) return 1;
  static char name[100];
  snprintf(name, sizeof(name), "%s", ptsname(g_ptm));
  g_remote_tty = name;
  const int keep = open(name, O_RDWR | O_NOCTTY);      /* (the pty lives between two children) */
  if (keep < 0) return 1;
  wrong_arguments();
  one_answer();
  enrollment();
  before_the_question();
  lost_terminal();
  no_socket();
  char p[100];
  snprintf(p, sizeof(p), "rm -rf %s", g_dir);
  if (system(p) != 0) g_fails++;
  printf("[*] %d checks, %d failed\n", g_checks, g_fails);
  printf(g_fails ? "[FAIL] karictl_remote\n" : "[PASS] karictl_remote\n");
  return g_fails != 0;
}
