/*
 * karictl_remote.c - the remote control channel, managed on the DNS host (0.8 B1).  See karictl_remote.h.
 *
 * What the daemon says is escaped there, because a part of it comes from the network; it is checked here once more before it reaches the terminal of root.  The question whether a new
 * peer is to be let in is asked on /dev/tty only: neither a pipe nor a script can answer it, and there is no option that leaves it out.
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "dns_ctrl_admin.h"
#include "dns_portable.h"
#include "karictl_remote.h"

#define PUBKEY_LEN 2592                    /* ML-DSA-87 */
#define FPR_DIGITS 32

#ifdef KARIDNS_UNIT_TEST
const char *g_remote_tty = "/dev/tty";
#else
static const char *const g_remote_tty = "/dev/tty";
#endif

void karictl_remote_usage(FILE *fp) {
    fprintf(fp,
        "  remote enroll --name NAME [--allow RIGHT,...] [--minutes N] [--expect-fingerprint FPR | --pubkey FILE]\n"
        "                              let a new peer in: prints a code for `karidns-ctrl enroll` on its host, shows the fingerprint\n"
        "                              of the key that comes, and asks on the terminal.  RIGHT: read (default), reload, reload-zone,\n"
        "                              reconfig, notify, retransfer, rollback.  With the fingerprint or the public key of the peer\n"
        "                              given in advance nobody is asked, and another key is refused\n"
        "  remote approve NAME FPR | remote cancel\n"
        "                              decide about an enrollment whose terminal was lost\n"
        "  remote peers | remote show  the peers; the state of the remote control channel and its counters\n"
        "  remote feeds                which peers have the present list of the zones that this server gives (publish-feed); the exit\n"
        "                              status is 1 when one of them does not\n"
        "  remote revoke NAME          a peer is out at once and for good.  Always this when its key may be known to somebody\n"
        "                              else, never a rotation: who holds the key could rotate it first\n"
        "  remote remove NAME          a peer is out at once, but its key is not revoked: with a new code it can be enrolled again.\n"
        "                              For a host that is given up, or a peer that is out because a clock was wrong (`remote peers`)\n"
        "  remote rotate --server-key [--drop-pending]\n"
        "                              a new key for this server; the peers get it with their next connection\n"
        "  remote rotate --server-key --finish [--force]\n"
        "                              delete the old one (--force: also when a peer has not confirmed the new one; it has to be\n"
        "                              enrolled again)\n"
        "                              (`remote` needs root; -s before the command is its admin-socket)\n");
}

/* === the connection ========================================================================================================================================================= */

typedef struct {
    int fd;
    char b[CTRL_ADMIN_LINE_MAX + 1];
    size_t have, used;                     /* octets in b, and those of the line that was returned last */
} conn_t;

static bool send_all(int fd, const char *p, size_t n) {
    while (n > 0) {
        const ssize_t k = send(fd, p, n, 0);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        p += k;
        n -= (size_t)k;
    }
    return true;
}

static int remote_connect(const char *path) {
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    if (snprintf(un.sun_path, sizeof(un.sun_path), "%s", path) >= (int)sizeof(un.sun_path)) {
        fprintf(stderr, "karictl: the path of the admin socket is too long: %s\n", path);
        return -1;
    }
    const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd >= 0 && connect(fd, (struct sockaddr *)&un, sizeof(un)) == 0) return fd;
    fprintf(stderr, "karictl: cannot connect to %s: %s%s\n", path, strerror(errno),
            errno == ENOENT || errno == ECONNREFUSED ? " (is remote-control in karidns.conf, and does karidns run?)" : errno == EACCES ? " (this needs root)" : "");
    if (fd >= 0) close(fd);
    return -1;
}

/* The next line, without anything that is not a printing character.  NULL: the end, an error, or nothing for timeout_ms */
static char *next_line(conn_t *c, int timeout_ms) {
    memmove(c->b, c->b + c->used, c->have - c->used);
    c->have -= c->used;
    c->used = 0;
    for (;;) {
        char *const nl = memchr(c->b, '\n', c->have);
        if (nl) {
            *nl = '\0';
            c->used = (size_t)(nl - c->b) + 1;
            for (char *p = c->b; p < nl; p++) if ((unsigned char)*p < ' ' || (unsigned char)*p >= 0x7f) *p = '?';
            return c->b;
        }
        struct pollfd p = { .fd = c->fd, .events = POLLIN };
        const int r = c->have < sizeof(c->b) - 1 ? poll(&p, 1, timeout_ms) : 0;
        if (r < 0 && errno == EINTR) continue;
        const ssize_t k = r > 0 ? recv(c->fd, c->b + c->have, sizeof(c->b) - 1 - c->have, 0) : 0;
        if (k <= 0) return NULL;
        c->have += (size_t)k;
    }
}

/* a value as the protocol wants it */
static void put_value(char *out, size_t cap, size_t *o, const char *v) {
    for (; *v; v++) {
        const unsigned char c = (unsigned char)*v;
        const int n = c > ' ' && c < 0x7f && c != '%' ? snprintf(out + *o, cap - *o, "%c", c) : snprintf(out + *o, cap - *o, "%%%02X", c);
        if (n > 0 && (size_t)n < cap - *o) *o += (size_t)n;
    }
}

/* === output ================================================================================================================================================================== */

/* the value of key= in a line of ROW or PENDING, up to the next space; "" when it is not there */
static const char *value(const char *line, const char *key, char out[512]) {
    const size_t n = strlen(key);
    out[0] = '\0';
    for (const char *p = strchr(line, ' '); p; p = strchr(p + 1, ' ')) {
        if (strncmp(p + 1, key, n) != 0 || p[1 + n] != '=') continue;
        snprintf(out, 512, "%.*s", (int)strcspn(p + 2 + n, " "), p + 2 + n);
        break;
    }
    return out;
}

/* 32 digits in 8 groups, as the client shows them */
static const char *groups(const char *fpr, char out[48]) {
    size_t o = 0;
    for (size_t i = 0; fpr[i] && i < FPR_DIGITS; i++) {
        if (i && i % 4 == 0) out[o++] = ' ';
        out[o++] = fpr[i];
    }
    out[o] = '\0';
    return out;
}

static void print_peer(const char *l) {
    char v[512], g[48];
    printf("%s\n", value(l, "name", v));
    printf("  rights         %s\n", value(l, "rights", v));
    printf("  key            %s\n", groups(value(l, "key", v), g));
    if (strcmp(value(l, "new-key", v), "-") != 0) printf("  new key        %s  (not used yet)\n", groups(v, g));
    printf("  last handshake %s\n", strcmp(value(l, "last", v), "-") == 0 ? "never" : v);
    if (value(l, "out-until", v)[0] && strcmp(v, "-") != 0) printf("  out until      %s  (a clock was ahead, or the replay record is being recovered)\n", v);
    printf("  sessions       %s\n", value(l, "sessions", v));
    if (strcmp(value(l, "server-key", v), "current") != 0) printf("  new server key %s\n", v);
}

static const char *ago(const char *seconds, char out[40]) {
    const unsigned long long s = strtoull(seconds, NULL, 10);
    if (s < 120) snprintf(out, 40, "%llu s ago", s);
    else if (s < 7200) snprintf(out, 40, "%llu min ago", s / 60);
    else if (s < 172800) snprintf(out, 40, "%llu h ago", s / 3600);
    else snprintf(out, 40, "%llu days ago", s / 86400);
    return out;
}

/* false: this peer does not have what it should */
static bool print_feed(const char *l) {
    char peer[512], feed[512], state[512], v[512], t[40];
    (void)value(l, "peer", peer);
    (void)value(l, "feed", feed);
    (void)value(l, "state", state);
    printf("peer  %-16s %-8s ", peer, strcmp(state, "no-list") == 0 ? "no list" : state);
    if (strcmp(state, "ok") == 0) printf("has the present list of '%s', asked %s", feed, ago(value(l, "asked", v), t));
    else if (strcmp(state, "behind") == 0 && strcmp(value(l, "right", v), "-") == 0) printf("does not have the list of '%s' yet", feed);
    else if (strcmp(state, "behind") == 0) printf("does not have the present list of '%s', the one before it had %s", feed, ago(v, t));
    else if (strcmp(state, "silent") == 0) printf("asked for '%s' %s, and not since then", feed, ago(value(l, "asked", v), t));
    else if (strcmp(state, "never") == 0 && strcmp(value(l, "enrolled", v), "no") == 0) printf("is in the peers of '%s', and is no peer of this server: enroll it", feed);
    else if (strcmp(state, "never") == 0) printf("has not asked for '%s' since karidns-ctrl was started", feed);
    else printf("there is no whole list of '%s' for it yet", feed);
    if (strtoul(value(l, "fetches", v), NULL, 10) > 0) printf(", transfers: %s", v);
    printf("\n");
    return strcmp(state, "ok") == 0;
}

/* The lines of an answer up to its end; the exit status */
typedef enum { ROWS_ITEMS = 0, ROWS_PEERS, ROWS_FEEDS } rows_t;
static int finish(conn_t *c, int timeout_ms, rows_t rows) {
    char v[512], w[512];
    bool all = true;
    unsigned n = 0;
    for (char *l; (l = next_line(c, timeout_ms)) != NULL;) {
        if (strncmp(l, "ROW ", 4) == 0) {
            n++;
            if (rows == ROWS_PEERS) print_peer(l);
            else if (rows == ROWS_FEEDS) all = print_feed(l) && all;
            else if (strncmp(l, "ROW running=", 12) == 0) printf("Accepted by the DNS process before, and not recalled: %s\n", l + 12);
            else printf("%-24s %s\n", value(l, "item", v), value(l, "value", w));
            continue;
        }
        if (strncmp(l, "OK ", 3) == 0) {
            if (strcmp(l, "OK end") != 0) printf("%s\n", l + 3);
            if (rows == ROWS_FEEDS && n == 0) printf("this server gives no feed (publish-feed)\n");
            return all ? 0 : 1;
        }
        if (strncmp(l, "ERROR ", 6) == 0) {
            const char *const text = strchr(l + 6, ' ');
            fprintf(stderr, "karictl: %s\n", text ? text + 1 : l + 6);
            return 1;
        }
        fprintf(stderr, "karictl: an answer that is not known: %s\n", l);
        return 1;
    }
    fprintf(stderr, "karictl: the connection ended without an answer: it is not known whether this was done.  Look at `karictl remote peers` and at the log of the server\n");
    return 1;
}

/* The next line that is no NOTE; those are shown */
static char *after_notes(conn_t *c, int timeout_ms) {
    char *l;
    while ((l = next_line(c, timeout_ms)) != NULL && strncmp(l, "NOTE ", 5) == 0) fprintf(stderr, "karictl: note: %s\n", l + 5);
    return l;
}

/* === enrollment ================================================================================================================================================================ */

#define END_READS 16

/* A read of the terminal has ended with 0 octets: is it gone, or was that the end of input that somebody has typed (^D)?  The systems show a hang-up in different ways, and macOS 15
 * in none of the first two.  What holds on all of them: a terminal that is gone gives its 0 octets at once and for ever, and one that is there waits for the next key. */
static bool tty_gone(int tty) {
    struct termios t;
    struct pollfd p = { .fd = tty, .events = POLLIN };
    if (tcgetattr(tty, &t) != 0 || (poll(&p, 1, 0) == 1 && (p.revents & POLLHUP))) return true;
    for (int i = 0; i < END_READS; i++) {            /* (^D can have been typed more than once) */
        fd_set in;
        struct timeval now = { 0, 0 };
        char c;
        FD_ZERO(&in);
        FD_SET(tty, &in);
        const int r = select(tty + 1, &in, NULL, NULL, &now);
        if (r == 0) return false;
        const ssize_t k = r > 0 ? read(tty, &c, 1) : -1;
        if (k < 0 && errno == EINTR) continue;
        if (k != 0) return k < 0;
    }
    return true;
}

/* The question (9.2 step 7).  Only y or yes is a yes; an empty line, another word, the end of the input are a no.  1 yes, 0 no, -1: the window has ended meanwhile,
 * -2: the terminal is gone, which is no answer */
static int ask(int tty, int sock) {
    char a[64];
    size_t n = 0;
    for (;;) {
        fd_set in;                         /* (select(): poll() does not take a terminal on macOS) */
        FD_ZERO(&in);
        FD_SET(tty, &in);
        FD_SET(sock, &in);
        if (select((tty > sock ? tty : sock) + 1, &in, NULL, NULL, NULL) < 0) {
            if (errno == EINTR) continue;
            return -2;
        }
        if (FD_ISSET(sock, &in)) return -1;
        char c;
        const ssize_t k = read(tty, &c, 1);
        if (k < 0 && errno == EINTR) continue;
        if (k < 0 || (k == 0 && tty_gone(tty))) return -2;
        if (k == 0 || c == '\n') break;
        if (n < sizeof(a) - 1) a[n++] = c;
    }
    a[n] = '\0';
    return strcmp(a, "y") == 0 || strcmp(a, "yes") == 0;
}

static int enroll(conn_t *c, int tty, int minutes) {
    const int wait = (minutes + 1) * 60 * 1000;                      /* the window ends by itself, and says so */
    char *l = after_notes(c, 60000);
    if (!l || strncmp(l, "CODE ", 5) != 0) {
        c->used = 0;
        if (l) l[strlen(l)] = '\n';
        return finish(c, 1000, false);
    }
    printf("Enrollment code, for one use within %d minute%s:\n\n  ", minutes, minutes == 1 ? "" : "s");
    fflush(stdout);                        /* (the code itself goes around stdio, whose buffer would keep it for as long as the question is open) */
    for (size_t at = 5, n = strlen(l); at < n;) {
        const ssize_t k = write(STDOUT_FILENO, l + at, n - at);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) break;
        at += (size_t)k;
    }
    kari_wipe(l, strlen(l));
    printf("\n\nOn the other host: karidns-ctrl enroll --server ADDRESS --name NAME\n");
    fflush(stdout);
    l = after_notes(c, wait);
    if (!l || strncmp(l, "PENDING ", 8) != 0) {
        c->used = 0;
        if (l) l[strlen(l)] = '\n';
        return finish(c, 1000, false);
    }
    char name[512], from[512], port[512], says[512], fpr[512], g[48], cmd[64];
    value(l, "fpr", fpr);
    (void)tcflush(tty, TCIFLUSH);          /* what was typed before the fingerprint was there is no answer to the question */
    dprintf(tty, "\nA client asks to be the peer '%s'.\n  from:            %s port %s\n  calls itself:    %s\n  Key fingerprint: %s\nCompare it with the one shown on the client.  Approve? [y/N] ", value(l, "name", name),
            value(l, "from", from), value(l, "port", port), value(l, "suggested", says), groups(fpr, g));
    const int yes = ask(tty, c->fd);
    if (yes == -2) {                       /* the window stays open (9.2): another connection can decide */
        fprintf(stderr, "karictl: the terminal is gone.  The enrollment waits for `karictl remote approve %s FPR` or `karictl remote cancel`\n", name);
        return 1;
    }
    if (yes < 0) dprintf(tty, "\n");
    else {
        const int n = snprintf(cmd, sizeof(cmd), yes ? "APPROVE %.32s\n" : "REJECT\n", fpr);
        if (!send_all(c->fd, cmd, (size_t)n)) fprintf(stderr, "karictl: %s\n", strerror(errno));
    }
    return finish(c, 60000, false);
}

/* 32 hexadecimal digits, also in groups as they are shown.  false: it is not a fingerprint */
static bool fingerprint(const char *in, char out[FPR_DIGITS + 1]) {
    size_t n = 0;
    for (; *in; in++) {
        if (*in == ' ' || *in == ':') continue;
        const char c = *in >= 'A' && *in <= 'F' ? (char)(*in + 32) : *in;
        if (n == FPR_DIGITS || !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        out[n++] = c;
    }
    out[n] = '\0';
    return n == FPR_DIGITS;
}

static bool pubkey(const char *path, char *out, size_t cap, size_t *o) {
    unsigned char k[PUBKEY_LEN + 1];
    size_t n = 0;
    ssize_t r;
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    while (fd >= 0 && n < sizeof(k) && (r = read(fd, k + n, sizeof(k) - n)) > 0) n += (size_t)r;
    if (fd >= 0) close(fd);
    if (fd < 0 || n != PUBKEY_LEN) {
        fprintf(stderr, "karictl: %s: %s\n", path, fd < 0 ? strerror(errno) : "not a public key of `karidns-ctrl keygen --pubkey-out` (2592 octets)");
        return false;
    }
    for (size_t i = 0; i < n; i++) *o += (size_t)snprintf(out + *o, cap - *o, "%02x", k[i]);
    return true;
}

/* === arguments ================================================================================================================================================================== */

static int bad(const char *what, const char *arg) {
    fprintf(stderr, "karictl: remote: %s%s%s\n", what, arg ? ": " : "", arg ? arg : "");
    return 2;
}

typedef struct { const char *name; const char **val; bool *flag; } opt_t;

/* The options of a command: "--x value", "--x=value", or a flag.  0, or 2 after saying what is wrong */
static int options(int argc, char **argv, const opt_t *o, size_t n) {
    for (int i = 0; i < argc; i++) {
        const char *const eq = strchr(argv[i], '=');
        const size_t len = eq ? (size_t)(eq - argv[i]) : strlen(argv[i]);
        size_t k = 0;
        while (k < n && !(strlen(o[k].name) == len && strncmp(o[k].name, argv[i], len) == 0)) k++;
        if (k == n) return bad("unknown option", argv[i]);
        if (o[k].flag) {
            if (eq || *o[k].flag) return bad(eq ? "this option has no value" : "given twice", argv[i]);
            *o[k].flag = true;
            continue;
        }
        const char *const v = eq ? eq + 1 : i + 1 < argc ? argv[++i] : NULL;
        if (!v || !*v || *o[k].val) return bad(!v || !*v ? "this option needs a value" : "given twice", o[k].name);
        *o[k].val = v;
    }
    return 0;
}

static int run_enroll(const char *path, int argc, char **argv) {
    static char line[CTRL_ADMIN_LINE_MAX];
    static conn_t c;
    const char *name = NULL, *allow = NULL, *minutes = NULL, *expect = NULL, *file = NULL;
    const opt_t o[] = { { "--name", &name, NULL }, { "--allow", &allow, NULL }, { "--minutes", &minutes, NULL }, { "--expect-fingerprint", &expect, NULL }, { "--pubkey", &file, NULL } };
    char fpr[FPR_DIGITS + 1];
    if (options(argc, argv, o, sizeof(o) / sizeof(o[0])) != 0) return 2;
    if (!name) return bad("enroll needs --name NAME", NULL);
    char *end = NULL;
    const long m = minutes ? strtol(minutes, &end, 10) : 10;
    if (m < 1 || m > 10 || (end && *end)) return bad("--minutes is 1 to 10", minutes);
    if (expect && file) return bad("--expect-fingerprint and --pubkey say the same: give one of them", NULL);
    if (expect && !fingerprint(expect, fpr)) return bad("not a fingerprint of 32 hexadecimal digits", expect);
    size_t n = (size_t)snprintf(line, sizeof(line), CTRL_ADMIN_VERSION " enroll minutes=%ld name=", m);
    put_value(line, sizeof(line), &n, name);
    n += (size_t)snprintf(line + n, sizeof(line) - n, " allow=");
    put_value(line, sizeof(line), &n, allow ? allow : "read");
    if (expect) n += (size_t)snprintf(line + n, sizeof(line) - n, " fpr=%s", fpr);
    if (file) {
        n += (size_t)snprintf(line + n, sizeof(line) - n, " pubkey=");
        if (!pubkey(file, line, sizeof(line), &n)) return 2;
    }
    line[n++] = '\n';
    /* before the window opens: a code that nobody can follow up would only stay valid for ten minutes */
    const int tty = expect || file ? -1 : open(g_remote_tty, O_RDWR | O_CLOEXEC | O_NOCTTY);
    if (!expect && !file && tty < 0) return bad("there is no terminal to ask on whether the new peer is the right one.  Give its fingerprint in advance (`karidns-ctrl keygen` shows it): --expect-fingerprint FPR", NULL);
    if (tty >= 0) signal(SIGHUP, SIG_DFL);           /* also under nohup: the end of the terminal ends this program, not the window */
    memset(&c, 0, sizeof(c));
    c.fd = remote_connect(path);
    int rc = 2;
    if (c.fd >= 0) {
        signal(SIGPIPE, SIG_IGN);
        rc = send_all(c.fd, line, n) ? enroll(&c, tty, (int)m) : 1;
        close(c.fd);
    }
    if (tty >= 0) close(tty);
    return rc;
}

/* a command with one answer */
static int run(const char *path, int timeout_s, const char *cmd, const char *name, const char *fpr, rows_t rows) {
    static conn_t c;
    char line[1024];
    size_t n = (size_t)snprintf(line, sizeof(line), CTRL_ADMIN_VERSION " %s", cmd);
    if (name) {
        n += (size_t)snprintf(line + n, sizeof(line) - n, " name=");
        put_value(line, sizeof(line) - 60, &n, name);
    }
    if (fpr) n += (size_t)snprintf(line + n, sizeof(line) - n, " fpr=%s", fpr);
    line[n++] = '\n';
    memset(&c, 0, sizeof(c));
    c.fd = remote_connect(path);
    if (c.fd < 0) return 2;
    signal(SIGPIPE, SIG_IGN);
    const int rc = send_all(c.fd, line, n) ? finish(&c, timeout_s * 1000, rows) : 1;
    close(c.fd);
    return rc;
}

int karictl_remote(const char *path, int timeout_s, int argc, char **argv) {
    const char *const cmd = argc > 0 ? argv[0] : "";
    char fpr[FPR_DIGITS + 1];
    if (strcmp(cmd, "enroll") == 0) return run_enroll(path, argc - 1, argv + 1);
    if (strcmp(cmd, "rotate") == 0) {
        bool key = false, drop = false, end = false, force = false;
        const opt_t o[] = { { "--server-key", NULL, &key }, { "--drop-pending", NULL, &drop }, { "--finish", NULL, &end }, { "--force", NULL, &force } };
        if (options(argc - 1, argv + 1, o, 4) != 0) return 2;
        if (!key) return bad("rotate needs --server-key (the key of a peer is rotated on its own host: karidns-ctrl rotate)", NULL);
        if (drop && end) return bad("--drop-pending belongs to the start of a rotation, not to --finish", NULL);
        if (force && !end) return bad("--force belongs to --finish", NULL);
        return run(path, timeout_s, end ? force ? "rotate server-key=1 finish=1 force=1" : "rotate server-key=1 finish=1" : drop ? "rotate server-key=1 drop-pending=1" : "rotate server-key=1", NULL, NULL, ROWS_ITEMS);
    }
    const bool one = strcmp(cmd, "revoke") == 0 || strcmp(cmd, "remove") == 0;
    if (one) return argc == 2 && argv[1][0] != '-' && argv[1][0] ? run(path, timeout_s, cmd, argv[1], NULL, ROWS_ITEMS) : bad("one NAME is needed", cmd);
    if (strcmp(cmd, "approve") == 0) {
        if (argc != 3 || !argv[1][0] || !fingerprint(argv[2], fpr)) return bad("approve needs NAME and the whole fingerprint (32 digits; in quotes when it has spaces)", NULL);
        return run(path, timeout_s, cmd, argv[1], fpr, ROWS_ITEMS);
    }
    const bool feeds = strcmp(cmd, "feeds") == 0, none = feeds || strcmp(cmd, "peers") == 0 || strcmp(cmd, "show") == 0 || strcmp(cmd, "cancel") == 0;
    if (none && argc == 1) return run(path, timeout_s, cmd, NULL, NULL, feeds ? ROWS_FEEDS : strcmp(cmd, "peers") == 0 ? ROWS_PEERS : ROWS_ITEMS);
    bad(none ? "this command has no arguments" : "a command is needed: enroll, approve, cancel, peers, feeds, show, revoke, remove or rotate", none ? cmd : NULL);
    return 2;
}
