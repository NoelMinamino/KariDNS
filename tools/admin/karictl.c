#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/ucred.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdbool.h>
#include <time.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <stdint.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include "dns_wire.h"
#include "dns_utils.h"
#include "dns_json.h"
#include "dns_mem_advice.h"
#include "karictl_report.h"
#include "karictl_remote.h"
#include "dns_ctrl_admin.h"

#ifndef explicit_bzero
#if defined(OPENSSL_VERSION_NUMBER)
#define explicit_bzero(ptr, len) OPENSSL_cleanse(ptr, len)
#else
static inline void karictl_explicit_bzero(void *p, size_t n) {
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--) *vp++ = 0;
}
#define explicit_bzero karictl_explicit_bzero
#endif
#endif

char *karictl_read_entire_file(const char *path) {
  FILE *f = fopen(path, "r");
  if (!f) return NULL;
  fseek(f, 0, SEEK_END);
  long len = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (len < 0) { fclose(f); return NULL; }
  char *buf = malloc(len + 1);
  if (!buf) { fclose(f); return NULL; }
  fread(buf, 1, len, f);
  buf[len] = '\0';
  fclose(f);
  return buf;
}

/* 設定ファイル中で、コメント (# // /＊ ＊/) と引用符内の文字列を除いた最初の単語 word を探し、
 * その直後を返す。サンプルの説明コメントに書かれた secret "..."; や socket "..."; を拾わないため。 */
static char *karictl_find_word(char *cfg, const char *word) {
    size_t wl = strlen(word);
    char *p = cfg;
    while (*p) {
        if (*p == '#' || (*p == '/' && p[1] == '/')) {
            while (*p && *p != '\n') p++;
        } else if (*p == '/' && p[1] == '*') {
            p += 2;
            while (*p && !(*p == '*' && p[1] == '/')) p++;
            if (*p) p += 2;
        } else if (*p == '"') {
            p++;
            while (*p && *p != '"') p++;
            if (*p) p++;
        } else if (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '{' || *p == '}' || *p == ';') {
            p++;
        } else {
            char *start = p;
            while (*p && !strchr(" \t\r\n{};\"#", *p) && !(*p == '/' && (p[1] == '/' || p[1] == '*'))) p++;
            if ((size_t)(p - start) == wl && memcmp(start, word, wl) == 0) return p;
        }
    }
    return NULL;
}

static char *extract_secret_from_text(const char *text) {
    char *cfg = text ? strdup(text) : NULL;
    if (!cfg) return NULL;
    const size_t cfg_len = strlen(cfg);
    
    char *secret = NULL;
    char *p = karictl_find_word(cfg, "secret");
    if (p) {
        while (*p == ' ' || *p == '\t' || *p == '\n') p++;
        if (*p == '"') {
            p++;
            char *end = strchr(p, '"');
            if (end) {
                size_t secret_len = end - p;
                if (secret_len > 4096) {
                    secret_len = 4096;
                }
                *end = '\0';
                secret = strndup(p, secret_len);
                if (!secret) {
                    explicit_bzero(cfg, cfg_len);
                    free(cfg);
                    return NULL;
                }
            }
        }
    }
    explicit_bzero(cfg, cfg_len);   /* (the copy holds the secret, like the text it came from) */
    free(cfg);
    return secret;
}

static char *extract_socket_from_text(const char *text, const char *word) {
    char *cfg = text ? strdup(text) : NULL;
    if (!cfg) return NULL;
    
    char *sock = NULL;
    char *p = karictl_find_word(cfg, word);
    if (p) {
        while (*p == ' ' || *p == '\t' || *p == '\n') p++;
        if (*p == '"') {
            p++;
            char *end = strchr(p, '"');
            if (end) {
                size_t sock_len = end - p;
                if (sock_len > 1024) {
                    sock_len = 1024;
                }
                *end = '\0';
                sock = strndup(p, sock_len);
            }
        }
    }
    free(cfg);
    return sock;
}

/* karictl.conf の algorithm を読む (引用符付き・無しの両方)。未指定なら NULL。
 * secret/socket と同じく、ファイル中で最初に現れる "algorithm" の値を使う。 */
static char *extract_algorithm_from_text(const char *text) {
    char *cfg = text ? strdup(text) : NULL;
    if (!cfg) return NULL;

    char *alg = NULL;
    char *p = karictl_find_word(cfg, "algorithm");
    if (p) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        bool quoted = (*p == '"');
        if (quoted) p++;
        size_t n = 0;
        while (p[n] && n < 64 &&
               (quoted ? p[n] != '"' : (p[n] != ';' && p[n] != ' ' && p[n] != '\t' && p[n] != '\n' && p[n] != '\r'))) {
            n++;
        }
        if (n > 0 && n < 64) alg = strndup(p, n);
    }
    free(cfg);
    return alg;
}

char *extract_secret_from_config(const char *path) {
    char *cfg = karictl_read_entire_file(path);
    char *v = extract_secret_from_text(cfg);
    if (cfg) { explicit_bzero(cfg, strlen(cfg)); free(cfg); }
    return v;
}

char *extract_socket_from_config(const char *path) {
    char *cfg = karictl_read_entire_file(path);
    char *v = extract_socket_from_text(cfg, "socket");
    free(cfg);
    return v;
}

char *extract_algorithm_from_config(const char *path) {
    char *cfg = karictl_read_entire_file(path);
    char *v = extract_algorithm_from_text(cfg);
    free(cfg);
    return v;
}

/* T4-L3: karictl.conf as karictl_open_session() uses it: opened once and checked on that descriptor (no stat-then-open race), read from it.
 * A file that holds a secret and that group or others may read or write is refused, as the server refuses such a conninfo-file
 * (dns_db_pgsql.c): the secret runs every control command.  NULL = refused or unreadable (said on stderr). */
static char *karictl_read_conf_checked(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { fprintf(stderr, "Could not read secret from %s: %s\n", path, strerror(errno)); return NULL; }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size > 1024 * 1024) {
        fprintf(stderr, "karictl: %s is not a regular file of at most 1 MiB\n", path);
        close(fd);
        return NULL;
    }
    char *buf = malloc((size_t)st.st_size + 1);
    size_t got = 0;
    while (buf && got < (size_t)st.st_size) {
        ssize_t n = read(fd, buf + got, (size_t)st.st_size - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (!buf) { fprintf(stderr, "karictl: out of memory\n"); return NULL; }
    buf[got] = '\0';
    char *secret = extract_secret_from_text(buf);
    if (secret && (st.st_mode & (S_IRGRP | S_IWGRP | S_IROTH | S_IWOTH))) {
        fprintf(stderr, "karictl: %s holds the control secret and can be read or written by group or others (mode %04o); "
                        "it must be private to its owner: chmod 600 %s\n", path, (unsigned)(st.st_mode & 07777), path);
        explicit_bzero(secret, strlen(secret));
        free(secret);
        explicit_bzero(buf, got);
        free(buf);
        return NULL;
    }
    if (secret) { explicit_bzero(secret, strlen(secret)); free(secret); }
    return buf;
}

/* 制御チャネルの HMAC。karidns 側 (dns_tsig.c の TSIG アルゴリズム表) と同じ名前を受け付ける。 */
static const EVP_MD *karictl_hmac_md(const char *alg) {
    if (!alg) return EVP_sha256();
    size_t len = strlen(alg);
    if (len > 0 && alg[len - 1] == '.') len--;   // "hmac-sha256." のような FQDN 形式も許す
    static const struct { const char *name; const EVP_MD *(*fn)(void); } tbl[] = {
        { "hmac-md5.sig-alg.reg.int", EVP_md5 },
        { "hmac-md5",    EVP_md5    },
        { "hmac-sha1",   EVP_sha1   },
        { "hmac-sha224", EVP_sha224 },
        { "hmac-sha256", EVP_sha256 },
        { "hmac-sha384", EVP_sha384 },
        { "hmac-sha512", EVP_sha512 },
    };
    for (size_t i = 0; i < sizeof(tbl) / sizeof(tbl[0]); i++) {
        if (strlen(tbl[i].name) == len && strncasecmp(alg, tbl[i].name, len) == 0) return tbl[i].fn();
    }
    return NULL;
}

/* -t: how long karictl waits for each piece of the server's reply (SO_RCVTIMEO on the control socket; rndc -t, default 60 s).  Without a
 * limit a server that accepted the connection and never answered held karictl for ever (seen in the fault-injection sweep, PR #175). */
static int g_reply_timeout = 60;
static bool g_timeout_told;
static ssize_t ctl_recv(int sock, void *buf, size_t len) {
    ssize_t r = recv(sock, buf, len, 0);
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && !g_timeout_told) {
        g_timeout_told = true;
        fprintf(stderr, "karictl: no reply from the server within %d s (-t sets the limit)\n", g_reply_timeout);
    }
    return r;
}

/* 0.7 WP5, `karictl store` on ZFS: the ARC figures.  The server cannot read the kstat sysctls inside its sandbox, karictl can (it runs outside
 * it), so the reply of the server ends with them: the same keys in the same format (design 9.1).  Values are 64-bit counters (or 32-bit,
 * which a zero-initialised little-endian 64-bit buffer also holds). */
static bool karictl_arc_read(const char *name, uint64_t *v) {
    char key[96];
    uint64_t x = 0;
    size_t l = sizeof(x);
    snprintf(key, sizeof(key), "kstat.zfs.misc.arcstats.%s", name);
    if (sysctlbyname(key, &x, &l, NULL, 0) != 0 || (l != 4 && l != 8)) return false;
    *v = x;
    return true;
}
/* a number of the server's reply: `"store.memory.limit_bytes":N` (JSON), `store.memory.limit_bytes=N` (key=value) or `  limit_bytes = N` in the section `memory:` (text) */
static bool karictl_reply_num(const char *buf, int fmt, const char *label, uint64_t *v) {
    char needle[96];
    if (fmt == 1) snprintf(needle, sizeof(needle), "\"store.memory.%s\":", label);
    else if (fmt == 2) snprintf(needle, sizeof(needle), "\nstore.memory.%s=", label);
    else snprintf(needle, sizeof(needle), "\n  %s = ", label);
    const char *p = fmt == 0 ? strstr(buf, "\nmemory:\n") : buf;
    if (!p) return false;
    p = strstr(p, needle);
    if (!p) return false;
    p += strlen(needle);
    if (!isdigit((unsigned char)*p)) return false;
    *v = strtoull(p, NULL, 10);
    return true;
}
/* 0.7 S6, design 3.6: on ZFS the Backend's heap, the ARC, the loader and the system have to fit in RAM.  The server cannot read vfs.zfs.arc.max (sandbox), so the sum is made here
 * from the server's memory figures and the host's.  Appends `store.memory.arc.*` (nothing when the server has no memory figures). */
static void karictl_store_add_arc_sum(char *buf, size_t cap, size_t *len, int fmt) {
    uint64_t arc_max = 0, ram = 0, lim = 0, be = 0, ld = 0;
    uint64_t copy = 1;
    if (karictl_reply_num(buf, fmt, "copy_mode", &copy) && !copy) return;       /* (MAP mode: the images are file pages of the page cache, not heap and not the ARC: nothing to sum) */
    size_t l = sizeof(arc_max);
    if (sysctlbyname("vfs.zfs.arc.max", &arc_max, &l, NULL, 0) != 0 || (l != 4 && l != 8)) return;
    ram = ma_host_ram();
    if (!karictl_reply_num(buf, fmt, "limit_bytes", &lim)) lim = 0;
    bool have = lim > 0 && karictl_reply_num(buf, fmt, "backend_limit_bytes", &be) && karictl_reply_num(buf, fmt, "loader_limit_bytes", &ld);
    if (!have) have = karictl_reply_num(buf, fmt, "backend_all_bytes", &be) && karictl_reply_num(buf, fmt, "loader_all_bytes", &ld);
    if (!have) return;
    ma_arc_t a;
    ma_arc_sum(be, arc_max, ld, ram, &a);
    char txt[480];
    ma_text_arc(txt, sizeof(txt), &a);
    char add[1400];
    size_t n = 0;
#define SUM_PUT(...) do { int w_ = snprintf(add + n, sizeof(add) - n, __VA_ARGS__); if (w_ > 0 && (size_t)w_ < sizeof(add) - n) n += (size_t)w_; } while (0)
    if (fmt == 1) {
        SUM_PUT(",\"store.memory.arc.backend_bytes\":%llu,\"store.memory.arc.arc_max_bytes\":%llu,\"store.memory.arc.loader_bytes\":%llu,\"store.memory.arc.other_bytes\":%llu,"
                "\"store.memory.arc.total_bytes\":%llu,\"store.memory.arc.ram_bytes\":%llu,\"store.memory.arc.pct\":%u,\"store.memory.arc.level\":\"%s\",\"store.memory.arc.text\":\"",
                (unsigned long long)a.backend, (unsigned long long)a.arc_max, (unsigned long long)a.loader, (unsigned long long)a.other, (unsigned long long)a.total,
                (unsigned long long)a.ram, a.pct, ma_level_name(a.level));
        const size_t room = sizeof(add) - n - 4;                                  /* (the end of the object always fits) */
        const size_t w = dns_json_escape(add + n, room, txt, strlen(txt));
        n += w < room ? w : room - 1;
        SUM_PUT("\"}\n");
        while (*len > 0 && (buf[*len - 1] == '\n' || buf[*len - 1] == '}')) { (*len)--; if (buf[*len] == '}') break; }
        buf[*len] = '\0';
    } else if (fmt == 2) {
        SUM_PUT("store.memory.arc.backend_bytes=%llu\nstore.memory.arc.arc_max_bytes=%llu\nstore.memory.arc.loader_bytes=%llu\nstore.memory.arc.other_bytes=%llu\n"
                "store.memory.arc.total_bytes=%llu\nstore.memory.arc.ram_bytes=%llu\nstore.memory.arc.pct=%u\nstore.memory.arc.level=%s\n",
                (unsigned long long)a.backend, (unsigned long long)a.arc_max, (unsigned long long)a.loader, (unsigned long long)a.other, (unsigned long long)a.total,
                (unsigned long long)a.ram, a.pct, ma_level_name(a.level));
    } else {
        SUM_PUT("\narc sum:\n  %s\n  level = %s\n", txt, ma_level_name(a.level));
    }
#undef SUM_PUT
    if (*len + n < cap) { memcpy(buf + *len, add, n); *len += n; buf[*len] = '\0'; }
}
static void karictl_store_add_arc(char *buf, size_t cap, size_t *len, int fmt /* 0 text, 1 JSON, 2 key=value */) {
    static const struct { const char *kstat, *key; } m[] = {
        { "size", "size_bytes" }, { "c", "target_bytes" }, { "c_min", "target_min_bytes" }, { "c_max", "target_max_bytes" },
        { "hits", "hits" }, { "misses", "misses" }, { "compressed_size", "compressed_bytes" }, { "uncompressed_size", "uncompressed_bytes" },
    };
    char key[8][32];
    uint64_t val[10];
    int n = 0;
    uint64_t hits = 0, misses = 0;
    bool have_h = false, have_m = false;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); i++) {
        uint64_t v;
        if (!karictl_arc_read(m[i].kstat, &v)) continue;
        if (strcmp(m[i].key, "hits") == 0) { hits = v; have_h = true; }
        if (strcmp(m[i].key, "misses") == 0) { misses = v; have_m = true; }
        snprintf(key[n], sizeof(key[n]), "%s", m[i].key);
        val[n++] = v;
    }
    char add[1024];
    size_t a = 0;
#define ARC_PUT(...) do { int w_ = snprintf(add + a, sizeof(add) - a, __VA_ARGS__); if (w_ > 0 && (size_t)w_ < sizeof(add) - a) a += (size_t)w_; } while (0)
    uint64_t pct = 0;
    bool have_pct = have_h && have_m && hits + misses > 0;
    if (have_pct) pct = hits * 100 / (hits + misses);
    if (fmt == 1) {
        ARC_PUT(",\"store.cache.arc.available\":%d", n > 0 ? 1 : 0);
        for (int i = 0; i < n; i++) ARC_PUT(",\"store.cache.arc.%s\":%llu", key[i], (unsigned long long)val[i]);
        if (have_pct) ARC_PUT(",\"store.cache.arc.hit_pct\":%llu", (unsigned long long)pct);
        ARC_PUT("}\n");
        while (*len > 0 && (buf[*len - 1] == '\n' || buf[*len - 1] == '}')) { (*len)--; if (buf[*len] == '}') break; }
        buf[*len] = '\0';
    } else if (fmt == 2) {
        ARC_PUT("store.cache.arc.available=%d\n", n > 0 ? 1 : 0);
        for (int i = 0; i < n; i++) ARC_PUT("store.cache.arc.%s=%llu\n", key[i], (unsigned long long)val[i]);
        if (have_pct) ARC_PUT("store.cache.arc.hit_pct=%llu\n", (unsigned long long)pct);
    } else {
        ARC_PUT("\narc:\n");
        if (n == 0) ARC_PUT("  available = 0\n");
        for (int i = 0; i < n; i++) ARC_PUT("  %s = %llu\n", key[i], (unsigned long long)val[i]);
        if (have_pct) ARC_PUT("  hit_pct = %llu\n", (unsigned long long)pct);
    }
#undef ARC_PUT
    if (*len + a < cap) { memcpy(buf + *len, add, a); *len += a; buf[*len] = '\0'; }
}

static void karictl_usage(FILE *fp, const char *argv0) {
    fprintf(fp, "Usage: %s [-c config_path] [-f config_path] [-s socket_path] [-t seconds] [-v] <command> [args...]\n", argv0);
    fprintf(fp, "  -t seconds                  how long to wait for the server's reply (1-86400, default 60)\n");
    fprintf(fp,
        "Commands:\n"
        "  status                      server status\n"
        "  reload                      reload the configuration and the zone files, then ask the database loader to compare\n"
        "                              its databases with the zones served (the reply returns at once: karictl dbstatus)\n"
        "  reload -force               as reload, and the loader lists every zone of its databases again (a pass) instead of reading the change log: with the zone store it\n"
        "                              is the release of the mass-delete guard (the zones the database no longer lists are deleted; see karictl store: store.recon.guard.*)\n"
        "  reload <zone> [view] [force]\n"
        "                              read one zone again: a zone file, or a zone of the database.  A program zone: a new plugin\n"
        "                              when its program settings in the active configuration changed; else the RELOAD line\n"
        "                              (program-reload-line yes); else a new plugin with the same settings (a full reload leaves\n"
        "                              such a plugin alone).  The old plugin answers until the new one is up.  For a database zone the\n"
        "                              reply is the loader's answer (applied, unchanged, hidden, deleted, rejected, failed);\n"
        "                              force sends it even when its content is the one the server already has (not a zone\n"
        "                              that is out of memory: the next query reads it anyway).  A zone that was\n"
        "                              just added to the database is found by its name; with several views that take\n"
        "                              database zones and none named, every one is asked (one reply line)\n"
        "  reconfig                    reload the configuration only\n"
        "  stop                        stop the server\n"
        "  notify <zone> [view]        send NOTIFY for the zone now (zone files and database zones)\n"
        "  retransfer <zone> [view]    transfer a secondary zone again (a database zone is a primary: use reload)\n"
        "  rollback <zone> [view] [local]\n"
        "                              publish the version that was served before the last reload of the zone file (or the\n"
        "                              last install from the database) again, with SOA serial = the current serial + 1, so\n"
        "                              that the secondaries follow (IXFR, NOTIFY).  A primary zone only; the previous\n"
        "                              version is kept for rollback-window (default 1h); a signed zone is refused (roll\n"
        "                              back in the database and sign again), except with local: the old version, with its\n"
        "                              old serial, on this server only (the secondaries do not follow).  Once per reload:\n"
        "                              a second rollback is refused.  zonestatus shows 'rolled back (serial N, from M)'\n"
        "  zonestatus <zone> [view]    serial of the zone; a database zone also shows its source id and last result\n"
        "  observatory [zone] [view]   per-zone statistics\n"
        "  stats [-f prometheus|json] [zone [view]] [--zones PATTERN] [--limit N] [--after CURSOR]\n"
        "                              the counters of the server, its views and zones as Prometheus text (default) or JSON.\n"
        "                              Zones come in pages, in the order of the server's zone tables (not alphabetical):\n"
        "                              --zones is a glob (example.*), --limit stops after N zones and prints the cursor to\n"
        "                              go on with (--after).  -f here is the format; before the command it is the\n"
        "                              configuration file\n"
        "  ipcstats                    the queries and replies lost between the Frontend routers and the Backend workers, as ipc.<name>=<n> lines\n"
        "  tlsstats                    the DNS-over-TLS connections, handshakes and certificates, as tls.<name>=<n> lines\n"
        "  replstatus [feed]           the feeds that the server gives (publish-feed) and takes (replicate): state, zones, what is\n"
        "                              missing and why; ends with 1 when one is not ok\n"
        "  plugins [zone [view]]       the plugin of each program zone: state, pid, user, starts, queries waiting, dropped past\n"
        "                              program-max-waiting, timeouts, failures (one line each, key=value)\n"
        "  dbstatus [zone [view]]      the database loader, the last batch, the zones of the database\n"
        "  store [-j | -k] [zone <name> [view]]\n"
        "                              the zone store (database zones kept on disk): state, zones, attaches, cold queries, cache,\n"
        "                              memory.  -j prints one JSON object, -k key=value lines (stable key names: docs/karictl.md);\n"
        "                              zone <name> shows one zone's record (an index lookup, the zone is not attached)\n"
        "  store compact | checkpoint | scrub start | scrub stop\n"
        "                              clean the segments of the store now (at full speed), write a checkpoint, start or stop a scrub\n"
        "                              (a full control key; not for a read-only one)\n"
        "  trace [level]               raise the debug level by one (up to 99), or set it (0-99): the channels with\n"
        "                              severity dynamic, and karidns.run in options { directory }, follow it\n"
        "  notrace                     set the debug level to 0\n"
        "  tsig-keygen [keyname]       print a TSIG key\n");
    karictl_remote_usage(fp);
    fprintf(fp,
        "  support-report [-o FILE] [-c CONFIG] [--names]\n"
        "                              write one local file for a bug report: versions, system, the configuration (CONFIG, default\n"
        "                              the running server's, else karidns.conf) and the replies of status, stats, ipcstats,\n"
        "                              tlsstats, store, dbstatus and plugins.  Nothing is sent anywhere.  Zone names, addresses, paths and other names\n"
        "                              are replaced by pseudonyms (--names keeps them); secrets are redacted always.  FILE is made\n"
        "                              new, mode 0600; works without a running server too\n"
        "Examples:\n"
        "  karictl reload example.test\n"
        "  karictl reload example.test force\n"
        "  karictl zonestatus example.test\n"
        "  karictl rollback example.test\n"
        "  karictl stats > /var/tmp/node_exporter/karidns.prom.$$ && mv /var/tmp/node_exporter/karidns.prom.$$ /var/tmp/node_exporter/karidns.prom\n"
        "  karictl stats -f json example.test\n"
        "  karictl stats --zones '*.example.test' --limit 100\n"
        "  karictl trace 3\n"
        "  karictl support-report\n"
        "  karictl support-report -o report.txt -c karidns.conf\n"
        "A zone name that exists in several views needs the view name after it: reload <zone> <view> [force]\n");
}

/* Connect to the control socket and authenticate (challenge/response HMAC).  Returns the descriptor, or -1 with the exit code in *rc.
 * One connection carries one command: a command that needs several (karictl stats pages) calls this again. */
static int karictl_open_session(const char *conf_path, const char *cli_sock_path, int *rc) {
    char *conf_text = karictl_read_conf_checked(conf_path);
    if (!conf_text) { *rc = 2; return -1; }
    char *secret_b64 = extract_secret_from_text(conf_text);
    char *cfg_alg = extract_algorithm_from_text(conf_text);
    char *cfg_sock = extract_socket_from_text(conf_text, "socket");
    explicit_bzero(conf_text, strlen(conf_text));
    free(conf_text);
    if (!secret_b64) {
        fprintf(stderr, "Could not read secret from %s\n", conf_path);
        free(cfg_alg);
        free(cfg_sock);
        *rc = 2; return -1;
    }

    size_t b64_len = strlen(secret_b64);
    if (b64_len > 341) { // 256*4/3 safe upper bound to prevent stack-buffer-overflow
        fprintf(stderr, "Secret in config too long (max ~341 base64 chars)\n");
        explicit_bzero(secret_b64, b64_len);
        free(secret_b64);
        free(cfg_alg);
        free(cfg_sock);
        *rc = 2; return -1;
    }

    uint8_t secret_decoded[256];
    int len = EVP_DecodeBlock(secret_decoded, (const unsigned char *)secret_b64, (int)b64_len);
    if (len < 0) {
        fprintf(stderr, "Failed to decode base64 secret\n");
        explicit_bzero(secret_b64, b64_len);
        free(secret_b64);
        free(cfg_alg);
        free(cfg_sock);
        *rc = 2; return -1;
    }
    int padding = 0;
    size_t pl = b64_len;   // EVP_DecodeBlock は前後の空白を読み飛ばす: '=' は空白を除いた末尾で数える (karidns 側の b64_padding と同じ)
    while (pl > 0 && isspace((unsigned char)secret_b64[pl - 1])) pl--;
    if (pl > 0 && secret_b64[pl - 1] == '=') padding++;
    if (pl > 1 && secret_b64[pl - 2] == '=') padding++;
    if (len - padding <= 0) {   /* "   ": no key at all */
        fprintf(stderr, "The secret in %s has no base64 data\n", conf_path);
        explicit_bzero(secret_b64, b64_len);
        free(secret_b64);
        free(cfg_alg);
        free(cfg_sock);
        *rc = 2; return -1;
    }
    size_t secret_decoded_len = len - padding;
    explicit_bzero(secret_b64, b64_len);
    free(secret_b64);

    /* karidns の control-channel { algorithm } と同じアルゴリズムを使う (省略時 hmac-sha256) */
    const EVP_MD *hmac_md = karictl_hmac_md(cfg_alg);
    if (!hmac_md) {
        fprintf(stderr, "Unsupported algorithm '%s' in %s (expected hmac-md5, hmac-sha1, hmac-sha224, "
                        "hmac-sha256, hmac-sha384 or hmac-sha512)\n", cfg_alg, conf_path);
        free(cfg_alg);
        free(cfg_sock);
        explicit_bzero(secret_decoded, sizeof(secret_decoded));
        *rc = 2; return -1;
    }
    free(cfg_alg);

    const char *target_sock = cli_sock_path ? cli_sock_path :
                              (cfg_sock ? cfg_sock : "/var/run/karidns/control.sock");
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    if (strlen(target_sock) >= sizeof(un.sun_path)) {
        fprintf(stderr, "Control socket path too long (max %zu bytes): %s\n", sizeof(un.sun_path) - 1, target_sock);
        if (cfg_sock) free(cfg_sock);
        explicit_bzero(secret_decoded, sizeof(secret_decoded));
        *rc = 1; return -1;
    }
    strncpy(un.sun_path, target_sock, sizeof(un.sun_path) - 1);
    un.sun_path[sizeof(un.sun_path) - 1] = '\0';
    if (cfg_sock) {
        free(cfg_sock);
        cfg_sock = NULL;
    }

    int sock = -1;
    int conn_res = -1;
    for (int attempt = 0; attempt < 10; attempt++) {
        sock = socket(AF_UNIX, SOCK_STREAM, 0);
        if (sock < 0) {
            perror("socket");
            explicit_bzero(secret_decoded, sizeof(secret_decoded));
            *rc = 1; return -1;
        }
        if (connect(sock, (struct sockaddr *)&un, sizeof(un)) == 0) {
            conn_res = 0;
            break;
        }
        close(sock);
        sock = -1;
        if ((errno == ECONNREFUSED || errno == EAGAIN) && attempt < 9) {
            usleep(25000); // 25ms backoff on connection congestion
            continue;
        }
        break;
    }

    if (conn_res < 0) {
        perror("connect");
        explicit_bzero(secret_decoded, sizeof(secret_decoded));
        *rc = 1; return -1;
    }
    struct timeval rtv = { .tv_sec = g_reply_timeout, .tv_usec = 0 };
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv)) != 0) {
        perror("setsockopt(SO_RCVTIMEO)");
        close(sock);
        explicit_bzero(secret_decoded, sizeof(secret_decoded));
        *rc = 1; return -1;
    }

    char buf[1024];
    ssize_t r = ctl_recv(sock, buf, sizeof(buf) - 1);
    if (r <= 0) {
        fprintf(stderr, "Failed to receive challenge\n");
        close(sock);
        explicit_bzero(secret_decoded, sizeof(secret_decoded));
        *rc = 1; return -1;
    }
    buf[r] = '\0';

    if (strncmp(buf, "CHALLENGE ", 10) != 0) {
        fprintf(stderr, "Invalid challenge format\n");
        close(sock);
        explicit_bzero(secret_decoded, sizeof(secret_decoded));
        *rc = 2; return -1;
    }

    char *challenge = buf + 10;
    char *nl = strchr(challenge, '\n');
    size_t challenge_len = (size_t)(nl ? (nl - challenge) : (buf + r - challenge));

#define EXPECTED_CHALLENGE_LEN 64
    if (challenge_len != EXPECTED_CHALLENGE_LEN) {
        fprintf(stderr, "Invalid challenge length: %zu\n", challenge_len);
        close(sock);
        explicit_bzero(secret_decoded, sizeof(secret_decoded));
        *rc = 2; return -1;
    }

    if (nl) *nl = '\0';

    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    if (!HMAC(hmac_md, secret_decoded, secret_decoded_len,
              (unsigned char*)challenge, challenge_len, md, &md_len)) {
        fprintf(stderr, "HMAC computation failed\n");
        explicit_bzero(secret_decoded, sizeof(secret_decoded));
        close(sock);
        *rc = 2; return -1;
    }
    explicit_bzero(secret_decoded, sizeof(secret_decoded));

    char auth_msg[256];
    char expected[2 * EVP_MAX_MD_SIZE + 1];
    for(unsigned int k=0; k<md_len; k++) snprintf(&expected[k*2], 3, "%02x", md[k]);
    expected[2 * md_len] = '\0';
    
    int mlen = snprintf(auth_msg, sizeof(auth_msg), "AUTH %s\n", expected);
    send(sock, auth_msg, snprintf_len(mlen, sizeof(auth_msg)), 0);

    r = ctl_recv(sock, buf, sizeof(buf) - 1);
    if (r <= 0) {
        fprintf(stderr, "Failed to receive auth response\n");
        close(sock);
        *rc = 2; return -1;
    }
    buf[r] = '\0';

    if (strncmp(buf, "OK", 2) != 0) {
        fprintf(stderr, "Authentication failed: %s", buf);
        close(sock);
        *rc = 2; return -1;
    }
    return sock;
}

/* ---- karictl stats (0.6.1): the counters of the server, its views and zones as Prometheus text (default; node_exporter textfile collector) or JSON ----
 * The formatting is done here from the binary snapshots the server sends (`status`, `stats`, `observatory`, `obspage`); the zones come in pages
 * (one connection each: a connection carries one command), so that a server with a million zones never builds one reply. */
#define STATS_PAGE 2000
#define STATS_VIEWS_MAX 64
#define STATS_VIEW_NAME_MAX 64
_Static_assert(sizeof(((zone_observatory_snapshot_t *)0)->view_name) == STATS_VIEW_NAME_MAX, "view name buffers must match");

typedef struct {
    bool json;
    const char *zone, *view;          /* karictl stats <zone> [view] */
    const char *pattern;              /* --zones */
    unsigned long limit;              /* --limit, 0 = all */
    const char *after;                /* --after: the cursor a truncated listing printed */
} stats_opts_t;

static bool ctl_read_full(int sock, void *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = ctl_recv(sock, (char *)buf + got, n - got);
        if (r <= 0) return false;
        got += (size_t)r;
    }
    return true;
}

/* One word of a control line: not empty, and no white space or control character (a space would make two words of it, a newline another command). */
static bool karictl_word_ok(const char *w) {
    if (w[0] == '\0') return false;
    for (const unsigned char *q = (const unsigned char *)w; *q; q++)
        if (*q <= 0x20 || *q == 0x7f) return false;
    return true;
}

/* one line (without the newline) of at most cap-1 bytes */
static bool ctl_read_line(int sock, char *buf, size_t cap) {
    size_t n = 0;
    while (n + 1 < cap) {
        ssize_t r = ctl_recv(sock, buf + n, 1);
        if (r <= 0) { buf[n] = '\0'; return false; }   /* (a caller prints the text: it must end) */
        if (buf[n] == '\n') break;
        n++;
    }
    buf[n] = '\0';
    return true;
}

/* "OK " and a structure of len bytes (status, stats).  Prints the server's ERROR line and returns 3, or 0 and fills out. */
static int ctl_fetch_struct(const char *conf_path, const char *cli_sock, const char *cmd, void *out, size_t len) {
    int rc = 0;
    int sock = karictl_open_session(conf_path, cli_sock, &rc);
    if (sock < 0) return rc;
    char line[64];
    snprintf(line, sizeof(line), "%s\n", cmd);
    send(sock, line, strlen(line), 0);
    char *buf = malloc(3 + len);
    if (!buf) { close(sock); return 1; }
    size_t got = 0;
    while (got < 3 + len) {
        ssize_t r = ctl_recv(sock, buf + got, 3 + len - got);
        if (r <= 0) break;
        got += (size_t)r;
        if (got >= 5 && strncmp(buf, "ERROR", 5) == 0) break;   /* a refusal is a line, shorter than the structure */
    }
    int ret = 0;
    if (got >= 5 && strncmp(buf, "ERROR", 5) == 0) {
        fprintf(stderr, "karictl: %s: %.*s", cmd, (int)(got < 200 ? got : 200), buf);
        ret = 3;
    } else if (got != 3 + len || strncmp(buf, "OK ", 3) != 0) {
        fprintf(stderr, "karictl: invalid %s response (%zu bytes, expected %zu; karictl and karidns versions differ?)\n", cmd, got, 3 + len);
        ret = 3;
    } else {
        memcpy(out, buf + 3, len);
    }
    free(buf);
    close(sock);
    return ret;
}

/* 0.7: the queries and replies lost between the routers and the workers (`ipcstats`: "ipc.<name>=<n>" lines of text, so that a server of another version
 * only has more or fewer of them).  Best effort for `stats` and `status`: a server that does not know the command answers ERROR, and nothing is shown. */
#define IPC_CTR_MAX 64
typedef struct { char name[48]; unsigned long long v; } ipc_ctr_t;

/* Parses the reply text (lines "ipc.<name>=<n>", or "tls." ...: prefix, 4 octets) into c[]; returns how many counters (0 for an ERROR reply or no reply). */
static int ctr_parse(const char *text, const char *prefix, ipc_ctr_t *c, int cap) {
    int n = 0;
    if (strncmp(text, prefix, 4) != 0) return 0;
    for (const char *p = text; *p && n < cap; ) {
        const char *eq = strchr(p, '='), *nl = strchr(p, '\n');
        if (!nl) break;
        if (eq && eq < nl && strncmp(p, prefix, 4) == 0 && (size_t)(eq - p - 4) < sizeof(c[n].name)) {
            memcpy(c[n].name, p + 4, (size_t)(eq - p - 4));
            c[n].name[eq - p - 4] = '\0';
            c[n].v = strtoull(eq + 1, NULL, 10);
            n++;
        }
        p = nl + 1;
    }
    return n;
}

static int ctr_fetch(const char *conf_path, const char *cli_sock, const char *cmd, const char *prefix, ipc_ctr_t *c, int cap) {
    int rc = 0;
    int sock = karictl_open_session(conf_path, cli_sock, &rc);
    if (sock < 0) return 0;
    send(sock, cmd, strlen(cmd), 0);
    char text[2048];
    size_t got = 0;
    while (got < sizeof(text) - 1) {
        ssize_t r = ctl_recv(sock, text + got, sizeof(text) - 1 - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    text[got] = '\0';
    close(sock);
    return ctr_parse(text, prefix, c, cap);
}

static int ipc_fetch(const char *conf_path, const char *cli_sock, ipc_ctr_t *c, int cap) { return ctr_fetch(conf_path, cli_sock, "ipcstats\n", "ipc.", c, cap); }

/* 0.8 A3: karidns-tls (`tlsstats`, "tls.<name>=<n>" lines); 0 also when the server has neither a DNS-over-TLS listener nor a peer that it reaches over TLS */
static unsigned long long ctr_get(const ipc_ctr_t *c, int n, const char *name) {
    for (int i = 0; i < n; i++)
        if (strcmp(c[i].name, name) == 0) return c[i].v;
    return 0;
}

static int tls_fetch(const char *conf_path, const char *cli_sock, ipc_ctr_t *c, int cap) {
    const int n = ctr_fetch(conf_path, cli_sock, "tlsstats\n", "tls.", c, cap);
    return ctr_get(c, n, "enabled") || ctr_get(c, n, "peers.enabled") ? n : 0;
}

/* Queries over TLS: part of the zones' TCP counters.  c was fetched before t, so there are never more of them; a zone that left memory without the zone store took its counters along */
static unsigned long long tls_queries(const ipc_ctr_t *c, int n, const karidns_stats_total_t *t) {
    const unsigned long long q = ctr_get(c, n, "queries");
    return q < t->tcp_queries ? q : t->tcp_queries;
}

/* Why karidns-tls ended last (karidns_tls_down_t) */
static void tls_down_text(const ipc_ctr_t *c, int n, char *b, size_t len) {
    const unsigned long long why = ctr_get(c, n, "down_why"), d = ctr_get(c, n, "down_detail");
    switch (why) {
        case KARIDNS_TLS_DOWN_SIGNAL: snprintf(b, len, "it was killed by signal %llu", d); break;
        case KARIDNS_TLS_DOWN_EXIT: snprintf(b, len, "it ended with status %llu", d); break;
        case KARIDNS_TLS_DOWN_VERSION: snprintf(b, len, "the program on disk is of another version than the running server: restart the server"); break;
        case KARIDNS_TLS_DOWN_BROKEN: snprintf(b, len, "it broke the rules of its link to the server and was killed"); break;
        case KARIDNS_TLS_DOWN_STILL: snprintf(b, len, "it stood still and was killed"); break;
        case KARIDNS_TLS_DOWN_LOST: snprintf(b, len, "the server could not take its end of the link to it (no descriptor or no memory left?)"); break;
        case KARIDNS_TLS_DOWN_CANNOT_START: snprintf(b, len, "it cannot be started"); break;
        default: snprintf(b, len, "it has not been started yet"); break;
    }
}


/* 0.8 A2: the program zones' plugins (`plugins`: one line per zone, "zone=... view=... mode=... state=... key=value ...", text, so that a server of another version only has
 * more or fewer keys).  Best effort for `stats`: a server that does not know the command answers ERROR and nothing is shown. */
#define PLUGIN_ROWS_MAX 256
typedef struct {
    char zone[256], view[64], mode[16], state[16], user[48], last_exit[24], breaker[8];
    long pid;
    unsigned long long starts, waiting, max_waiting, dropped_cap, timeouts, failures;
} plugin_row_t;

/* Parses the reply text into r[]; returns how many rows (0 for an ERROR reply or no program zone). */
static int plugin_parse(const char *text, plugin_row_t *r, int cap) {
    int n = 0;
    for (const char *p = text; *p && n < cap; ) {
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        if (strncmp(p, "zone=", 5) == 0) {
            plugin_row_t *row = &r[n];
            memset(row, 0, sizeof(*row));
            for (const char *t = p; t < nl; ) {
                const char *sp = memchr(t, ' ', (size_t)(nl - t));
                const char *te = sp ? sp : nl;
                const char *eq = memchr(t, '=', (size_t)(te - t));
                if (eq) {
                    const size_t kl = (size_t)(eq - t), vl = (size_t)(te - eq - 1);
                    char v[300];
                    snprintf(v, sizeof(v), "%.*s", (int)(vl < sizeof(v) - 1 ? vl : sizeof(v) - 1), eq + 1);
                    if (kl == 4 && strncmp(t, "zone", 4) == 0) snprintf(row->zone, sizeof(row->zone), "%s", v);
                    else if (kl == 4 && strncmp(t, "view", 4) == 0) snprintf(row->view, sizeof(row->view), "%s", strcmp(v, "-") == 0 ? "" : v);
                    else if (kl == 4 && strncmp(t, "mode", 4) == 0) snprintf(row->mode, sizeof(row->mode), "%s", v);
                    else if (kl == 5 && strncmp(t, "state", 5) == 0) snprintf(row->state, sizeof(row->state), "%s", v);
                    else if (kl == 4 && strncmp(t, "user", 4) == 0) snprintf(row->user, sizeof(row->user), "%s", v);
                    else if (kl == 9 && strncmp(t, "last_exit", 9) == 0) snprintf(row->last_exit, sizeof(row->last_exit), "%s", v);
                    else if (kl == 7 && strncmp(t, "breaker", 7) == 0) snprintf(row->breaker, sizeof(row->breaker), "%s", v);
                    else if (kl == 3 && strncmp(t, "pid", 3) == 0) row->pid = strtol(v, NULL, 10);
                    else if (kl == 6 && strncmp(t, "starts", 6) == 0) row->starts = strtoull(v, NULL, 10);
                    else if (kl == 7 && strncmp(t, "waiting", 7) == 0) row->waiting = strtoull(v, NULL, 10);
                    else if (kl == 11 && strncmp(t, "max_waiting", 11) == 0) row->max_waiting = strtoull(v, NULL, 10);
                    else if (kl == 11 && strncmp(t, "dropped_cap", 11) == 0) row->dropped_cap = strtoull(v, NULL, 10);
                    else if (kl == 8 && strncmp(t, "timeouts", 8) == 0) row->timeouts = strtoull(v, NULL, 10);
                    else if (kl == 8 && strncmp(t, "failures", 8) == 0) row->failures = strtoull(v, NULL, 10);
                }
                t = te < nl ? te + 1 : nl;
            }
            n++;
        }
        p = nl + 1;
    }
    return n;
}

static int plugin_fetch(const char *conf_path, const char *cli_sock, plugin_row_t *r, int cap) {
    int rc = 0;
    int sock = karictl_open_session(conf_path, cli_sock, &rc);
    if (sock < 0) return 0;
    static const char cmd[] = "plugins\n";
    send(sock, cmd, sizeof(cmd) - 1, 0);
    static char text[PLUGIN_ROWS_MAX * 420 + 64];
    size_t got = 0;
    while (got < sizeof(text) - 1) {
        ssize_t n = ctl_recv(sock, text + got, sizeof(text) - 1 - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    text[got] = '\0';
    close(sock);
    return plugin_parse(text, r, cap);
}

static const char *store_fill_name(int s) {
    static const char *const n[5] = { "none", "on-disk", "running", "ending", "blocked" };
    return s >= 0 && s < 5 ? n[s] : "none";
}
static const char *stats_rcode_name(int r) {
    static const char *const n[16] = { "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET",
                                       "NXRRSET", "NOTAUTH", "NOTZONE", "DSOTYPENI", "RCODE12", "RCODE13", "RCODE14", "RCODE15" };
    return n[r & 15];
}

/* Prometheus label value (text format: \\ \" and \n are escaped).  The format is UTF-8 and a scraper refuses the whole page for one bad label: an octet that is none
 * (a view name can hold any) is written as \DDD, as in a zone name, so that two names stay two labels */
static void prom_lv(const char *s) {
    putchar('"');
    size_t left = strlen(s), l;
    for (; left > 0; s += l, left -= l) {
        l = dns_json_utf8_len(s, left);
        if (l == 0) {
            printf("\\\\%03u", (unsigned)(unsigned char)*s);
            l = 1;
        } else if (l > 1) fwrite(s, 1, l, stdout);
        else if (*s == '\\') fputs("\\\\", stdout);
        else if (*s == '"') fputs("\\\"", stdout);
        else if (*s == '\n') fputs("\\n", stdout);
        else putchar(*s);
    }
    putchar('"');
}

static void json_str(const char *s) { dns_json_fput(stdout, s); }

#define ULL(x) ((unsigned long long)(x))

static void prom_family(const char *name, const char *type, const char *help) {
    printf("# HELP %s %s\n# TYPE %s %s\n", name, help, name, type);
}

static void prom_plugins(const plugin_row_t *pl, int npl) {
    if (npl <= 0) return;
    static const struct { const char *name, *type, *help; } fam[] = {
        { "karidns_plugin_up", "gauge", "1 when the plugin process of a program zone is up, 0 when it is down, refused or being started." },
        { "karidns_plugin_restarts_total", "counter", "Starts of a program zone's plugin after its first one (it ended, was killed at program-max-failures, or was replaced)." },
        { "karidns_plugin_waiting", "gauge", "Queries that hold or wait for a program zone's plugin now (program-max-waiting is the cap)." },
        { "karidns_plugin_dropped_cap_total", "counter", "Queries dropped unanswered because program-max-waiting queries were already waiting for the plugin." },
        { "karidns_plugin_timeouts_total", "counter", "Exchanges with a program zone's plugin that ran out of program-timeout." },
        { "karidns_plugin_failures_total", "counter", "Exchanges with a program zone's plugin that failed (a timeout is one); program-max-failures in a row end the plugin." },
    };
    for (size_t f = 0; f < sizeof(fam) / sizeof(fam[0]); f++) {
        prom_family(fam[f].name, fam[f].type, fam[f].help);
        for (int i = 0; i < npl; i++) {
            unsigned long long v = f == 0 ? (strcmp(pl[i].state, "up") == 0) : f == 1 ? (pl[i].starts > 0 ? pl[i].starts - 1 : 0) : f == 2 ? pl[i].waiting
                                 : f == 3 ? pl[i].dropped_cap : f == 4 ? pl[i].timeouts : pl[i].failures;
            printf("%s{zone=", fam[f].name); prom_lv(pl[i].zone); printf(",view="); prom_lv(pl[i].view); printf("} %llu\n", v);
        }
    }
}

static void prom_tls(const ipc_ctr_t *c, int n) {
    if (n <= 0) return;
    static const struct { const char *key, *name, *type, *help; } peers[] = {
        { "peers.running", "karidns_tls_peers_up", "gauge", "1 when karidns-tls for primaries and NOTIFY targets is running, 0 while it waits to be started again." },
        { "peers.active", "karidns_tls_peers_connections", "gauge", "Connections over TLS to primaries and NOTIFY targets that are open now." },
        { "peers.handshakes", "karidns_tls_peers_handshakes_total", "counter", "TLS handshakes with primaries and NOTIFY targets completed." },
        { "peers.handshake_errors", "karidns_tls_peers_handshake_errors_total", "counter", "TLS handshakes with primaries and NOTIFY targets that failed." },
        { "peers.unusable", "karidns_tls_peers_statements_unusable", "gauge", "tls statements of primaries and NOTIFY targets whose files cannot be used." },
        { "peers.starts", "karidns_tls_peers_starts_total", "counter", "Starts of karidns-tls for primaries and NOTIFY targets." },
    };
    if (ctr_get(c, n, "peers.enabled"))
        for (size_t f = 0; f < sizeof(peers) / sizeof(peers[0]); f++) {
            prom_family(peers[f].name, peers[f].type, peers[f].help);
            printf("%s %llu\n", peers[f].name, ctr_get(c, n, peers[f].key));
        }
    if (!ctr_get(c, n, "enabled")) return;
    static const struct { const char *key, *name, *type, *help; } fam[] = {
        { "running", "karidns_tls_up", "gauge", "1 when karidns-tls (DNS over TLS) is running, 0 while it waits to be started again." },
        { "active", "karidns_tls_clients", "gauge", "DNS-over-TLS connections open now, those in their handshake included." },
        { "accepted", "karidns_tls_accepted_total", "counter", "DNS-over-TLS connections accepted." },
        { "refused", "karidns_tls_refused_total", "counter", "DNS-over-TLS connections closed at accept: tls-clients were open, or karidns-tls did not run." },
        { "handshakes", "karidns_tls_handshakes_total", "counter", "TLS handshakes completed." },
        { "handshake_errors", "karidns_tls_handshake_errors_total", "counter", "TLS handshakes that failed or were not finished in time." },
        { "handshakes_delayed", "karidns_tls_handshakes_delayed_total", "counter", "DNS-over-TLS connections whose handshake had to wait: the handshakes used all of tls-handshake-share." },
        { "handshake_cpu_ms", "karidns_tls_handshake_cpu_milliseconds_total", "counter", "CPU time that karidns-tls used for handshakes." },
        { "reloads", "karidns_tls_certificate_loads_total", "counter", "Certificates loaded, at the start and at reloads." },
        { "reload_errors", "karidns_tls_certificate_load_errors_total", "counter", "Certificates refused (unreadable, damaged, or not of the key); the one before stays in use." },
        { "listeners_down", "karidns_tls_listeners_without_certificate", "gauge", "DNS-over-TLS listeners that have no usable certificate and close every connection." },
        { "listeners_closed", "karidns_tls_listeners_closed", "gauge", "DNS-over-TLS listeners that could not be opened after a crash of the server; they are tried again." },
        { "starts", "karidns_tls_starts_total", "counter", "Starts of karidns-tls: more than 1 means it ended and was started again." },
        { "memory_closes", "karidns_tls_memory_closes_total", "counter", "DNS-over-TLS connections closed because too many answers waited for clients that do not read." },
        { "late_wakes", "karidns_tls_late_wakes_total", "counter", "Sleeps of the link between karidns-tls and the Backend that ended by their time limit with work there: a busy host." },
        { "unanswered", "karidns_tls_unanswered_total", "counter", "DNS-over-TLS queries that got no end, whose connection was closed: a defect, always 0." },
        { "late_answers", "karidns_tls_late_answers_total", "counter", "Answers dropped because their DNS-over-TLS connection was gone." },
        { "link_broken", "karidns_tls_link_broken_total", "counter", "Links to karidns-tls that were given up because it broke a rule or stood still." },
        { "channel_full", "karidns_tls_channel_full_total", "counter", "DNS-over-TLS connections closed because karidns-tls did not take them in time." },
        { "transfers", "karidns_tls_transfers", "gauge", "Zone transfers to secondaries that run over TLS now (32 at most)." },
        { "updates_refused", "karidns_tls_updates_refused_total", "counter", "Dynamic updates over TLS answered with SERVFAIL because 4 others of their connection waited." },
    };
    for (size_t f = 0; f < sizeof(fam) / sizeof(fam[0]); f++) {
        prom_family(fam[f].name, fam[f].type, fam[f].help);
        printf("%s %llu\n", fam[f].name, ctr_get(c, n, fam[f].key));
    }
}

static void json_tls(const ipc_ctr_t *c, int n) {
    if (n <= 0) return;
    printf(",\"tls\":{");
    for (int i = 0; i < n; i++) { printf("%s", i ? "," : ""); json_str(c[i].name); printf(":%llu", c[i].v); }
    printf("}");
}

static void json_plugins(const plugin_row_t *pl, int npl) {
    if (npl <= 0) return;
    printf(",\"plugins\":[");
    for (int i = 0; i < npl; i++) {
        printf("%s{\"zone\":", i ? "," : ""); json_str(pl[i].zone);
        printf(",\"view\":"); json_str(pl[i].view);
        printf(",\"mode\":"); json_str(pl[i].mode);
        printf(",\"state\":"); json_str(pl[i].state);
        printf(",\"user\":"); json_str(pl[i].user);
        printf(",\"last_exit\":"); json_str(pl[i].last_exit);
        printf(",\"pid\":%ld,\"starts\":%llu,\"restarts\":%llu,\"waiting\":%llu,\"max_waiting\":%llu,\"dropped_cap\":%llu,"
               "\"timeouts\":%llu,\"failures\":%llu,\"breaker_open\":%s}", pl[i].pid, pl[i].starts, pl[i].starts > 0 ? pl[i].starts - 1 : 0, pl[i].waiting, pl[i].max_waiting,
               pl[i].dropped_cap, pl[i].timeouts, pl[i].failures, strcmp(pl[i].breaker, "open") == 0 ? "true" : "false");
    }
    printf("]");
}

static const char *const k_xfr_out_result[3] = { "done", "rejected", "aborted" };      /* karidns_stats_total_t.transfers_out */

static void prom_server(const karidns_status_t *st, const karidns_stats_total_t *t, const ipc_ctr_t *ipc, int nipc, const ipc_ctr_t *tls, int ntls, const plugin_row_t *pl, int npl) {
    const unsigned long long dot = tls_queries(tls, ntls, t);
    uint64_t unzoned = 0;
    for (int r = 0; r < KARIDNS_STATS_RCODES; r++) unzoned += t->unzoned_responses[r];
    prom_family("karidns_build_info", "gauge", "The running KariDNS version (value 1).");
    printf("karidns_build_info{version="); prom_lv(st->version); printf("} 1\n");
    prom_family("karidns_boot_time_seconds", "gauge", "Start time of the server, seconds since the epoch.");
    printf("karidns_boot_time_seconds %lld\n", (long long)st->boot_time);
    prom_family("karidns_last_configured_time_seconds", "gauge", "Time the configuration was last read, seconds since the epoch.");
    printf("karidns_last_configured_time_seconds %lld\n", (long long)st->last_configured_time);
    prom_family("karidns_zones", "gauge", "Zones served (a zone shared between views counts once).");
    printf("karidns_zones %d\n", st->num_zones);
    prom_family("karidns_worker_threads", "gauge", "Worker threads of the Backend.");
    printf("karidns_worker_threads %d\n", st->worker_threads);
    prom_family("karidns_transfers_running", "gauge", "Zone transfers running now.");
    printf("karidns_transfers_running %d\n", st->xfers_running);
    prom_family("karidns_tcp_clients", "gauge", "TCP clients connected now.");
    printf("karidns_tcp_clients %d\n", st->tcp_clients);
    prom_family("karidns_tcp_clients_high_water", "gauge", "Most TCP clients connected at the same time.");
    printf("karidns_tcp_clients_high_water %d\n", st->tcp_high_water);
    prom_family("karidns_zone_bytes", "gauge", "Bytes held by zone versions and IXFR differences (resident: served; retired: replaced, not freed yet; previous: kept for rollback).");
    printf("karidns_zone_bytes{source=\"database\",state=\"resident\"} %llu\n", ULL(st->db_bytes_resident));
    printf("karidns_zone_bytes{source=\"database\",state=\"retired\"} %llu\n", ULL(st->db_bytes_retired));
    printf("karidns_zone_bytes{source=\"database\",state=\"previous\"} %llu\n", ULL(st->db_bytes_previous));
    printf("karidns_zone_bytes{source=\"other\",state=\"resident\"} %llu\n", ULL(st->other_bytes_resident));
    printf("karidns_zone_bytes{source=\"other\",state=\"retired\"} %llu\n", ULL(st->other_bytes_retired));
    printf("karidns_zone_bytes{source=\"other\",state=\"previous\"} %llu\n", ULL(st->other_bytes_previous));
    prom_family("karidns_reclaim_snapshots_waiting", "gauge", "Retired zone snapshots not freed yet (a reader still holds the oldest, or it is being freed).");
    printf("karidns_reclaim_snapshots_waiting %llu\n", ULL(st->reclaim_snapshots_waiting));
    prom_family("karidns_reclaim_oldest_snapshot_age_seconds", "gauge", "How long the oldest retired zone snapshot has waited to be freed (0 when none waits).");
    printf("karidns_reclaim_oldest_snapshot_age_seconds %.3f\n", (double)st->reclaim_oldest_age_ms / 1000.0);
    prom_family("karidns_reclaim_zone_versions_waiting", "gauge", "Retired zone versions and objects on the retire stack, not freed yet.");
    printf("karidns_reclaim_zone_versions_waiting %llu\n", ULL(st->reclaim_zone_versions_waiting));
    prom_family("karidns_reclaim_warnings_total", "counter", "Warnings written because a retired zone snapshot waited longer than 60 s.");
    printf("karidns_reclaim_warnings_total %llu\n", ULL(st->reclaim_warnings));
    prom_family("karidns_secondaries_expired", "gauge", "Secondary zones past their expire deadline, by how they answer (stale: serve-stale with EDE 3; servfail: EDE 24).");
    printf("karidns_secondaries_expired{answer=\"stale\"} %llu\n", ULL(st->secondaries_expired_stale));
    printf("karidns_secondaries_expired{answer=\"servfail\"} %llu\n", ULL(st->secondaries_expired_servfail));
    prom_family("karidns_not_ready_dropped_total", "counter", "Ordinary queries not answered because the data of their answer was being loaded (not-ready-answer drop).");
    printf("karidns_not_ready_dropped_total %llu\n", ULL(st->not_ready_dropped));
    /* 0.8 K6: the state of the initial load of the database (none: 0 and no zone) */
    prom_family("karidns_db_starting", "gauge", "1 while the zones of the database are being loaded after the start (a query whose zone has not come yet is not answered), else 0.");
    printf("karidns_db_starting %d\n", st->db_state == KARIDNS_DB_STATE_STARTING ? 1 : 0);
    prom_family("karidns_db_start_seconds", "gauge", "How long the start of the database has lasted so far, or took (the last start).");
    printf("karidns_db_start_seconds %.3f\n", (double)st->db_state_ms / 1000.0);
    prom_family("karidns_db_zones_unread", "gauge", "Zones of the database that the zone store lists and has no body of yet (fetched in the background or when a query asks).");
    printf("karidns_db_zones_unread %llu\n", ULL(st->db_zones_unread));
    prom_family("karidns_db_start_dropped_total", "counter", "Ordinary queries not answered while the database was starting.");
    printf("karidns_db_start_dropped_total %llu\n", ULL(st->db_start_dropped));
    prom_family("karidns_store_fill_not_on_disk", "gauge", "1 while the first fill of the zone store is not on disk (a crash loses what came after its last durable point), else 0.");
    printf("karidns_store_fill_not_on_disk %d\n", st->store_fill >= KARIDNS_FILL_RUNS ? 1 : 0);
    prom_family("karidns_store_fill_blocked", "gauge", "1 while the checkpoint that ends the first fill cannot be written (no room, or an error of the disk), else 0.");
    printf("karidns_store_fill_blocked %d\n", st->store_fill == KARIDNS_FILL_BLOCKED ? 1 : 0);
    prom_family("karidns_store_fill_since_seconds", "gauge", "Since when the first fill is not on disk (unix time), 0 when it is.");
    printf("karidns_store_fill_since_seconds %lld\n", (long long)st->store_fill_since);
    prom_family("karidns_updates_waiting", "gauge", "Dynamic updates over UDP and TCP that wait for their turn.");
    printf("karidns_updates_waiting %u\n", st->updates_waiting);
    prom_family("karidns_updates_running", "gauge", "Dynamic updates over UDP and TCP that are being done now.");
    printf("karidns_updates_running %u\n", st->updates_running);
    prom_family("karidns_updates_total", "counter", "Dynamic updates over UDP and TCP that had passed allow-update or update-policy (done: whatever the answer; dropped: past update-quota; expired: waited for two minutes, SERVFAIL).");
    printf("karidns_updates_total{result=\"done\"} %llu\n", ULL(st->updates_done));
    printf("karidns_updates_total{result=\"dropped\"} %llu\n", ULL(st->updates_dropped));
    printf("karidns_updates_total{result=\"expired\"} %llu\n", ULL(st->updates_expired));
    prom_family("karidns_queries_total", "counter", "Queries answered for a zone, by transport (queries no zone answered are in karidns_unzoned_responses_total).");
    printf("karidns_queries_total{proto=\"udp\"} %llu\n", ULL(t->queries_total - t->tcp_queries));
    printf("karidns_queries_total{proto=\"tcp\"} %llu\n", ULL(t->tcp_queries) - dot);
    if (ctr_get(tls, ntls, "enabled")) printf("karidns_queries_total{proto=\"dot\"} %llu\n", dot);
    prom_family("karidns_responses_total", "counter", "Responses, by RCODE: the zones' (NOERROR includes NODATA) and those of queries no zone answered.");
    printf("karidns_responses_total{rcode=\"NOERROR\"} %llu\n", ULL(t->responses_noerror + t->responses_nodata + t->unzoned_responses[0]));
    printf("karidns_responses_total{rcode=\"FORMERR\"} %llu\n", ULL(t->unzoned_responses[1]));
    printf("karidns_responses_total{rcode=\"SERVFAIL\"} %llu\n", ULL(t->responses_servfail + t->unzoned_responses[2]));
    printf("karidns_responses_total{rcode=\"NXDOMAIN\"} %llu\n", ULL(t->responses_nxdomain + t->unzoned_responses[3]));
    printf("karidns_responses_total{rcode=\"NOTIMP\"} %llu\n", ULL(t->unzoned_responses[4]));
    printf("karidns_responses_total{rcode=\"REFUSED\"} %llu\n", ULL(t->responses_refused + t->unzoned_responses[5]));
    for (int r = 6; r < KARIDNS_STATS_RCODES; r++)
        if (t->unzoned_responses[r]) printf("karidns_responses_total{rcode=\"%s\"} %llu\n", stats_rcode_name(r), ULL(t->unzoned_responses[r]));
    prom_family("karidns_nodata_responses_total", "counter", "NOERROR responses without data (part of the NOERROR count).");
    printf("karidns_nodata_responses_total %llu\n", ULL(t->responses_nodata));
    prom_family("karidns_unzoned_responses_total", "counter", "Responses to queries no zone answered, by RCODE.");
    for (int r = 0; r < KARIDNS_STATS_RCODES; r++)
        if (r <= 5 || t->unzoned_responses[r])
            printf("karidns_unzoned_responses_total{rcode=\"%s\"} %llu\n", stats_rcode_name(r), ULL(t->unzoned_responses[r]));
    (void)unzoned;
    prom_family("karidns_edns_queries_total", "counter", "Queries with an OPT record.");
    printf("karidns_edns_queries_total %llu\n", ULL(t->edns_queries));
    prom_family("karidns_dnssec_ok_queries_total", "counter", "Queries with the DO bit.");
    printf("karidns_dnssec_ok_queries_total %llu\n", ULL(t->dnssec_do_queries));
    prom_family("karidns_ecs_queries_total", "counter", "Queries with an EDNS Client Subnet option.");
    printf("karidns_ecs_queries_total %llu\n", ULL(t->ecs_queries));
    prom_family("karidns_rrl_responses_total", "counter", "Responses limited by rate-limit (the server's count, which includes queries no zone answered).");
    printf("karidns_rrl_responses_total{action=\"dropped\"} %llu\n", ULL(st->rrl_dropped));
    printf("karidns_rrl_responses_total{action=\"slipped\"} %llu\n", ULL(st->rrl_slipped));
    prom_family("karidns_extended_errors_total", "counter", "Responses with an Extended DNS Error, by kind.");
    printf("karidns_extended_errors_total{kind=\"prohibited\"} %llu\n", ULL(st->ede_proh));
    printf("karidns_extended_errors_total{kind=\"not_authoritative\"} %llu\n", ULL(st->ede_na));
    printf("karidns_extended_errors_total{kind=\"not_supported\"} %llu\n", ULL(st->ede_ns));
    printf("karidns_extended_errors_total{kind=\"other\"} %llu\n", ULL(st->ede_oth));
    prom_family("karidns_dnstap_truncated_total", "counter", "dnstap messages cut because they did not fit.");
    printf("karidns_dnstap_truncated_total %llu\n", ULL(st->dnstap_truncated));
    prom_family("karidns_dnstap_dropped_total", "counter", "dnstap messages recorded but not delivered to the collector (queue_full: a ring was full; not_connected: no collector connected).");
    printf("karidns_dnstap_dropped_total{reason=\"queue_full\"} %llu\n", ULL(st->dnstap_dropped_queue_full));
    printf("karidns_dnstap_dropped_total{reason=\"not_connected\"} %llu\n", ULL(st->dnstap_dropped_not_connected));
    prom_family("karidns_dnstap_connected", "gauge", "1 when a dnstap collector is connected, 0 when not or when dnstap is not configured.");
    printf("karidns_dnstap_connected %d\n", st->dnstap_link == KARIDNS_DNSTAP_LINK_UP);
    prom_family("karidns_dnstap_reconnects_total", "counter", "Connections to the dnstap collector made by the background retry.");
    printf("karidns_dnstap_reconnects_total %llu\n", ULL(st->dnstap_reconnects));
    prom_family("karidns_notify_total", "counter", "NOTIFY messages sent and acknowledged.");
    printf("karidns_notify_total{event=\"sent\"} %llu\n", ULL(t->notify_sent));
    printf("karidns_notify_total{event=\"acknowledged\"} %llu\n", ULL(t->notify_ack));
    prom_family("karidns_transfers_in_total", "counter", "Zone transfers received from primaries.");
    printf("karidns_transfers_in_total{type=\"axfr\"} %llu\n", ULL(t->axfr_success));
    printf("karidns_transfers_in_total{type=\"ixfr\"} %llu\n", ULL(t->ixfr_success));
    prom_family("karidns_transfer_failures_total", "counter", "Refreshes of secondary zones that failed at every primary asked.");
    printf("karidns_transfer_failures_total %llu\n", ULL(t->xfer_failed));
    prom_family("karidns_transfers_out_total", "counter", "Requests for a zone transfer, by transport and by what became of them (rejected: an error answer; aborted: cut short).");
    for (int p = 0; p < (ctr_get(tls, ntls, "enabled") ? 2 : 1); p++)
        for (int r = 0; r < 3; r++) printf("karidns_transfers_out_total{proto=\"%s\",result=\"%s\"} %llu\n", p ? "tls" : "tcp", k_xfr_out_result[r], ULL(t->transfers_out[p][r]));
    prom_family("karidns_wirecache_total", "counter", "Response cache lookups.");
    printf("karidns_wirecache_total{result=\"hit\"} %llu\n", ULL(t->wirecache_hits));
    printf("karidns_wirecache_total{result=\"miss\"} %llu\n", ULL(t->wirecache_misses));
    prom_family("karidns_reload_failures_total", "counter", "Configuration reloads that failed or left zones unloaded.");
    printf("karidns_reload_failures_total %llu\n", ULL(t->reload_failures));
    if (nipc > 0) {
        prom_family("karidns_ipc_events_total", "counter", "Queries and replies handled or lost between the Frontend routers and the Backend workers (worker.spilled: taken by another worker because the first one's queue was full; the others with dropped or a bad message are losses, see karictl ipcstats).");
        for (int i = 0; i < nipc; i++) { printf("karidns_ipc_events_total{event="); prom_lv(ipc[i].name); printf("} %llu\n", ipc[i].v); }
    }
    prom_tls(tls, ntls);
    prom_plugins(pl, npl);
    prom_family("karidns_alerts_active", "gauge", "Threshold alerts (options and zone alerts blocks) that are raised now.");
    printf("karidns_alerts_active %llu\n", ULL(t->alerts_active));
    prom_family("karidns_alerts_zones", "gauge", "Zones with an alerts block that the last check looked at.");
    printf("karidns_alerts_zones %llu\n", ULL(t->alerts_zones));
    prom_family("karidns_alerts_check_seconds", "gauge", "How long the last alerts check took.");
    printf("karidns_alerts_check_seconds %.6f\n", (double)t->alerts_check_us / 1e6);
    prom_family("karidns_alerts_build_seconds", "gauge", "How long the last build of the list of zones with an alerts block took (done when the configuration is read).");
    printf("karidns_alerts_build_seconds %.6f\n", (double)t->alerts_build_us / 1e6);
}

static void json_server(const karidns_status_t *st, const karidns_stats_total_t *t, const ipc_ctr_t *ipc, int nipc, const ipc_ctr_t *tls, int ntls, const plugin_row_t *pl, int npl) {
    printf("\"server\":{\"version\":"); json_str(st->version);
    printf(",\"boot_time\":%lld,\"last_configured_time\":%lld,\"zones\":%d,\"worker_threads\":%d,\"transfers_running\":%d,"
           "\"tcp_clients\":%d,\"tcp_clients_high_water\":%d",
           (long long)st->boot_time, (long long)st->last_configured_time, st->num_zones, st->worker_threads, st->xfers_running,
           st->tcp_clients, st->tcp_high_water);
    printf(",\"zone_bytes\":{\"database\":{\"resident\":%llu,\"retired\":%llu,\"previous\":%llu},\"other\":{\"resident\":%llu,\"retired\":%llu,\"previous\":%llu}}",
           ULL(st->db_bytes_resident), ULL(st->db_bytes_retired), ULL(st->db_bytes_previous), ULL(st->other_bytes_resident),
           ULL(st->other_bytes_retired), ULL(st->other_bytes_previous));
    printf(",\"reclaim\":{\"snapshots_waiting\":%llu,\"oldest_snapshot_age_ms\":%llu,\"zone_versions_waiting\":%llu,\"warnings\":%llu}",
           ULL(st->reclaim_snapshots_waiting), ULL(st->reclaim_oldest_age_ms), ULL(st->reclaim_zone_versions_waiting), ULL(st->reclaim_warnings));
    printf(",\"secondaries_expired\":{\"total\":%llu,\"stale\":%llu,\"servfail\":%llu}", ULL(st->secondaries_expired), ULL(st->secondaries_expired_stale),
           ULL(st->secondaries_expired_servfail));
    printf(",\"not_ready_dropped\":%llu", ULL(st->not_ready_dropped));
    printf(",\"db_state\":\"%s\",\"db_start_ms\":%lld,\"db_zones_unread\":%llu,\"db_start_dropped\":%llu",
           st->db_state == KARIDNS_DB_STATE_STARTING ? "starting" : st->db_state == KARIDNS_DB_STATE_READY ? "ready" : "none", (long long)st->db_state_ms,
           ULL(st->db_zones_unread), ULL(st->db_start_dropped));
    printf(",\"store_fill\":\"%s\",\"store_fill_since\":%lld", store_fill_name(st->store_fill), (long long)st->store_fill_since);
    printf(",\"updates\":{\"waiting\":%u,\"running\":%u,\"done\":%llu,\"dropped\":%llu,\"expired\":%llu}", st->updates_waiting, st->updates_running, ULL(st->updates_done), ULL(st->updates_dropped),
           ULL(st->updates_expired));
    const unsigned long long dot = tls_queries(tls, ntls, t);
    printf(",\"queries\":{\"udp\":%llu,\"tcp\":%llu", ULL(t->queries_total - t->tcp_queries), ULL(t->tcp_queries) - dot);
    if (ctr_get(tls, ntls, "enabled")) printf(",\"dot\":%llu", dot);
    printf("}");
    printf(",\"responses\":{\"NOERROR\":%llu,\"FORMERR\":%llu,\"SERVFAIL\":%llu,\"NXDOMAIN\":%llu,\"NOTIMP\":%llu,\"REFUSED\":%llu",
           ULL(t->responses_noerror + t->responses_nodata + t->unzoned_responses[0]), ULL(t->unzoned_responses[1]),
           ULL(t->responses_servfail + t->unzoned_responses[2]), ULL(t->responses_nxdomain + t->unzoned_responses[3]),
           ULL(t->unzoned_responses[4]), ULL(t->responses_refused + t->unzoned_responses[5]));
    for (int r = 6; r < KARIDNS_STATS_RCODES; r++)
        if (t->unzoned_responses[r]) printf(",\"%s\":%llu", stats_rcode_name(r), ULL(t->unzoned_responses[r]));
    printf("},\"nodata_responses\":%llu,\"unzoned_responses\":{", ULL(t->responses_nodata));
    for (int r = 0, first = 1; r < KARIDNS_STATS_RCODES; r++) {
        if (r > 5 && !t->unzoned_responses[r]) continue;
        printf("%s\"%s\":%llu", first ? "" : ",", stats_rcode_name(r), ULL(t->unzoned_responses[r]));
        first = 0;
    }
    printf("},\"edns_queries\":%llu,\"dnssec_ok_queries\":%llu,\"ecs_queries\":%llu", ULL(t->edns_queries), ULL(t->dnssec_do_queries), ULL(t->ecs_queries));
    printf(",\"rrl\":{\"dropped\":%llu,\"slipped\":%llu}", ULL(st->rrl_dropped), ULL(st->rrl_slipped));
    printf(",\"extended_errors\":{\"prohibited\":%llu,\"not_authoritative\":%llu,\"not_supported\":%llu,\"other\":%llu}",
           ULL(st->ede_proh), ULL(st->ede_na), ULL(st->ede_ns), ULL(st->ede_oth));
    printf(",\"dnstap_truncated\":%llu,\"dnstap_dropped\":{\"queue_full\":%llu,\"not_connected\":%llu},\"dnstap_connected\":%s,\"dnstap_reconnects\":%llu",
           ULL(st->dnstap_truncated), ULL(st->dnstap_dropped_queue_full), ULL(st->dnstap_dropped_not_connected),
           st->dnstap_link == KARIDNS_DNSTAP_LINK_UP ? "true" : "false", ULL(st->dnstap_reconnects));
    if (nipc > 0) {
        printf(",\"ipc\":{");
        for (int i = 0; i < nipc; i++) { printf("%s", i ? "," : ""); json_str(ipc[i].name); printf(":%llu", ipc[i].v); }
        printf("}");
    }
    json_tls(tls, ntls);
    json_plugins(pl, npl);
    printf(",\"notify\":{\"sent\":%llu,\"acknowledged\":%llu}", ULL(t->notify_sent), ULL(t->notify_ack));
    printf(",\"transfers_in\":{\"axfr\":%llu,\"ixfr\":%llu,\"failures\":%llu}", ULL(t->axfr_success), ULL(t->ixfr_success), ULL(t->xfer_failed));
    printf(",\"transfers_out\":{");
    for (int p = 0; p < (ctr_get(tls, ntls, "enabled") ? 2 : 1); p++) {
        printf("%s\"%s\":{", p ? "," : "", p ? "tls" : "tcp");
        for (int r = 0; r < 3; r++) printf("%s\"%s\":%llu", r ? "," : "", k_xfr_out_result[r], ULL(t->transfers_out[p][r]));
        printf("}");
    }
    printf("}");
    printf(",\"wirecache\":{\"hit\":%llu,\"miss\":%llu},\"reload_failures\":%llu,\"alerts_active\":%llu,\"alerts_zones\":%llu,"
           "\"alerts_check_us\":%llu,\"alerts_build_us\":%llu}",
           ULL(t->wirecache_hits), ULL(t->wirecache_misses), ULL(t->reload_failures), ULL(t->alerts_active), ULL(t->alerts_zones),
           ULL(t->alerts_check_us), ULL(t->alerts_build_us));
}

/* The zones of a text-format listing are kept in memory, in this compact form (only what the series print, and the names), so that every metric
 * family can be written once and in one piece (Prometheus text format: all lines of a family together, HELP and TYPE once).  Records are in
 * chunks, so growing never copies them.  Memory: sizeof(zrec_t) = 184 bytes plus the zone name (about 25 bytes) per zone: about 210 MB for
 * 1,000,000 zones (JSON is streamed and keeps nothing).  --zones / --limit bound it. */
typedef struct {
    uint64_t queries_total, tcp_queries, responses_noerror, responses_nodata, responses_nxdomain, responses_servfail, responses_refused,
             edns_queries, dnssec_do_queries, ecs_queries, rrl_dropped, rrl_slipped, notify_sent, notify_ack, axfr_success, ixfr_success,
             xfer_failed, wirecache_hits, wirecache_misses;
    int64_t last_transfer_time;
    uint32_t soa_serial;
    bool is_secondary;
    const char *domain, *view_name;
} zrec_t;
#define ZCHUNK 4096
#define ZPOOL (1u << 20)
typedef struct {
    zrec_t **chunks;
    size_t nchunks, count;
    char *pool;                  /* the block names are being added to; full blocks stay where they are (the records point into them) */
    size_t pool_used;
    char **blocks;               /* every block, to free them */
    size_t nblocks;
    const char *last_view;
} zbuf_t;

static void zbuf_free(zbuf_t *b) {
    for (size_t i = 0; i < b->nchunks; i++) free(b->chunks[i]);
    for (size_t i = 0; i < b->nblocks; i++) free(b->blocks[i]);
    free(b->chunks);
    free(b->blocks);
    memset(b, 0, sizeof(*b));
}

static const char *zbuf_str(zbuf_t *b, const char *s) {
    size_t n = strlen(s) + 1;
    if (!b->pool || b->pool_used + n > ZPOOL) {
        char *blk = malloc(n > ZPOOL ? n : ZPOOL);
        char **nb = blk ? realloc(b->blocks, (b->nblocks + 1) * sizeof(*nb)) : NULL;
        if (!nb) { free(blk); return NULL; }
        b->blocks = nb;
        b->blocks[b->nblocks++] = blk;
        b->pool = blk;
        b->pool_used = 0;
    }
    char *p = b->pool + b->pool_used;
    memcpy(p, s, n);
    b->pool_used += n;
    return p;
}

static bool zbuf_add(zbuf_t *b, const zone_observatory_snapshot_t *s) {
    if (b->count == b->nchunks * ZCHUNK) {
        zrec_t **nc = realloc(b->chunks, (b->nchunks + 1) * sizeof(*nc));
        if (!nc) return false;
        b->chunks = nc;
        zrec_t *ck = malloc(ZCHUNK * sizeof(zrec_t));
        if (!ck) return false;
        b->chunks[b->nchunks++] = ck;
    }
    zrec_t *z = &b->chunks[b->count / ZCHUNK][b->count % ZCHUNK];
    z->queries_total = s->queries_total; z->tcp_queries = s->tcp_queries;
    z->responses_noerror = s->responses_noerror; z->responses_nodata = s->responses_nodata; z->responses_nxdomain = s->responses_nxdomain;
    z->responses_servfail = s->responses_servfail; z->responses_refused = s->responses_refused;
    z->edns_queries = s->edns_queries; z->dnssec_do_queries = s->dnssec_do_queries; z->ecs_queries = s->ecs_queries;
    z->rrl_dropped = s->rrl_dropped; z->rrl_slipped = s->rrl_slipped;
    z->notify_sent = s->notify_sent; z->notify_ack = s->notify_ack; z->axfr_success = s->axfr_success; z->ixfr_success = s->ixfr_success;
    z->xfer_failed = s->xfer_failed; z->wirecache_hits = s->wirecache_hits; z->wirecache_misses = s->wirecache_misses;
    z->last_transfer_time = (int64_t)s->last_transfer_time; z->soa_serial = s->soa_serial; z->is_secondary = s->is_secondary;
    z->domain = zbuf_str(b, s->domain);
    if (!z->domain) return false;
    if (!b->last_view || strcmp(b->last_view, s->view_name) != 0) {   /* (few views: the record points at the last one's copy) */
        b->last_view = zbuf_str(b, s->view_name);
        if (!b->last_view) return false;
    }
    z->view_name = b->last_view;
    b->count++;
    return true;
}

/* the zone families: one value of a zone each; label = the label that tells the series of a family apart (NULL = none) */
typedef struct {
    const char *name, *type, *help, *label, *lval;
    uint64_t (*get)(const zrec_t *);
} zone_family_t;
#define ZF(fn, expr) static uint64_t fn(const zrec_t *z) { return (uint64_t)(expr); }
ZF(zf_q_udp, z->queries_total - z->tcp_queries)
ZF(zf_q_tcp, z->tcp_queries)
ZF(zf_r_noerror, z->responses_noerror + z->responses_nodata)
ZF(zf_r_nxdomain, z->responses_nxdomain)
ZF(zf_r_servfail, z->responses_servfail)
ZF(zf_r_refused, z->responses_refused)
ZF(zf_r_nodata, z->responses_nodata)
ZF(zf_edns, z->edns_queries)
ZF(zf_do, z->dnssec_do_queries)
ZF(zf_ecs, z->ecs_queries)
ZF(zf_rrl_drop, z->rrl_dropped)
ZF(zf_rrl_slip, z->rrl_slipped)
ZF(zf_ntf_sent, z->notify_sent)
ZF(zf_ntf_ack, z->notify_ack)
ZF(zf_axfr, z->axfr_success)
ZF(zf_ixfr, z->ixfr_success)
ZF(zf_xfail, z->xfer_failed)
ZF(zf_wc_hit, z->wirecache_hits)
ZF(zf_wc_miss, z->wirecache_misses)
ZF(zf_serial, z->soa_serial)
ZF(zf_secondary, z->is_secondary ? 1 : 0)
ZF(zf_last_xfr, z->last_transfer_time > 0 ? z->last_transfer_time : 0)
static const zone_family_t k_zone_families[] = {
    { "karidns_zone_queries_total", "counter", "Queries answered for the zone, by transport.", "proto", "udp", zf_q_udp },
    { "karidns_zone_queries_total", "counter", NULL, "proto", "tcp", zf_q_tcp },
    { "karidns_zone_responses_total", "counter", "Responses of the zone, by RCODE (NOERROR includes NODATA).", "rcode", "NOERROR", zf_r_noerror },
    { "karidns_zone_responses_total", "counter", NULL, "rcode", "NXDOMAIN", zf_r_nxdomain },
    { "karidns_zone_responses_total", "counter", NULL, "rcode", "SERVFAIL", zf_r_servfail },
    { "karidns_zone_responses_total", "counter", NULL, "rcode", "REFUSED", zf_r_refused },
    { "karidns_zone_nodata_responses_total", "counter", "NOERROR responses of the zone without data (part of the NOERROR count).", NULL, NULL, zf_r_nodata },
    { "karidns_zone_edns_queries_total", "counter", "Queries for the zone with an OPT record.", NULL, NULL, zf_edns },
    { "karidns_zone_dnssec_ok_queries_total", "counter", "Queries for the zone with the DO bit.", NULL, NULL, zf_do },
    { "karidns_zone_ecs_queries_total", "counter", "Queries for the zone with an EDNS Client Subnet option.", NULL, NULL, zf_ecs },
    { "karidns_zone_rrl_responses_total", "counter", "Responses of the zone limited by rate-limit.", "action", "dropped", zf_rrl_drop },
    { "karidns_zone_rrl_responses_total", "counter", NULL, "action", "slipped", zf_rrl_slip },
    { "karidns_zone_notify_total", "counter", "NOTIFY messages for the zone.", "event", "sent", zf_ntf_sent },
    { "karidns_zone_notify_total", "counter", NULL, "event", "acknowledged", zf_ntf_ack },
    { "karidns_zone_transfers_in_total", "counter", "Transfers of the zone received from a primary.", "type", "axfr", zf_axfr },
    { "karidns_zone_transfers_in_total", "counter", NULL, "type", "ixfr", zf_ixfr },
    { "karidns_zone_transfer_failures_total", "counter", "Refreshes of the secondary zone that failed at every primary asked.", NULL, NULL, zf_xfail },
    { "karidns_zone_wirecache_total", "counter", "Response cache lookups for the zone.", "result", "hit", zf_wc_hit },
    { "karidns_zone_wirecache_total", "counter", NULL, "result", "miss", zf_wc_miss },
    { "karidns_zone_serial", "gauge", "SOA serial of the zone.", NULL, NULL, zf_serial },
    { "karidns_zone_secondary", "gauge", "1 when the zone is a secondary (or a catalog member), 0 for a primary.", NULL, NULL, zf_secondary },
    { "karidns_zone_last_transfer_time_seconds", "gauge", "Time of the last transfer received, seconds since the epoch (0: never).", NULL, NULL, zf_last_xfr },
};
#define ZONE_FAMILIES ((int)(sizeof(k_zone_families) / sizeof(k_zone_families[0])))

/* every zone, family by family: a family is written once, in one piece */
static void prom_zones(const zbuf_t *b) {
    for (int f = 0; f < ZONE_FAMILIES; f++) {
        const zone_family_t *fam = &k_zone_families[f];
        if (fam->help && b->count) prom_family(fam->name, fam->type, fam->help);
        for (size_t i = 0; i < b->count; i++) {
            const zrec_t *z = &b->chunks[i / ZCHUNK][i % ZCHUNK];
            printf("%s{zone=", fam->name);
            prom_lv(z->domain);
            printf(",view=");
            prom_lv(z->view_name[0] ? z->view_name : "default");
            if (fam->label) printf(",%s=\"%s\"", fam->label, fam->lval);
            printf("} %llu\n", ULL(fam->get(z)));
        }
    }
}

static void json_zone(const zone_observatory_snapshot_t *z) {
    printf("{\"zone\":"); json_str(z->domain);
    printf(",\"view\":"); json_str(z->view_name[0] ? z->view_name : "default");
    printf(",\"role\":\"%s\",\"serial\":%u,\"last_transfer_time\":%lld", z->is_secondary ? "secondary" : "primary", z->soa_serial,
           (long long)(z->last_transfer_time > 0 ? z->last_transfer_time : 0));
    printf(",\"queries\":{\"udp\":%llu,\"tcp\":%llu},\"responses\":{\"NOERROR\":%llu,\"NXDOMAIN\":%llu,\"SERVFAIL\":%llu,\"REFUSED\":%llu},\"nodata_responses\":%llu",
           ULL(z->queries_total - z->tcp_queries), ULL(z->tcp_queries), ULL(z->responses_noerror + z->responses_nodata),
           ULL(z->responses_nxdomain), ULL(z->responses_servfail), ULL(z->responses_refused), ULL(z->responses_nodata));
    printf(",\"edns_queries\":%llu,\"dnssec_ok_queries\":%llu,\"ecs_queries\":%llu,\"rrl\":{\"dropped\":%llu,\"slipped\":%llu}",
           ULL(z->edns_queries), ULL(z->dnssec_do_queries), ULL(z->ecs_queries), ULL(z->rrl_dropped), ULL(z->rrl_slipped));
    printf(",\"notify\":{\"sent\":%llu,\"acknowledged\":%llu},\"transfers_in\":{\"axfr\":%llu,\"ixfr\":%llu,\"failures\":%llu}",
           ULL(z->notify_sent), ULL(z->notify_ack), ULL(z->axfr_success), ULL(z->ixfr_success), ULL(z->xfer_failed));
    printf(",\"wirecache\":{\"hit\":%llu,\"miss\":%llu}}", ULL(z->wirecache_hits), ULL(z->wirecache_misses));
}

/* the sums per view, taken while the pages go by (only when every zone is listed) */
typedef struct {
    char name[STATS_VIEW_NAME_MAX];
    uint64_t zones, udp, tcp, noerror, nxdomain, servfail, refused, nodata;
} stats_view_t;

static void stats_view_add(stats_view_t *vs, size_t *nv, bool *overflow, const zone_observatory_snapshot_t *z) {
    const char *vn = z->view_name[0] ? z->view_name : "default";
    size_t i;
    for (i = 0; i < *nv; i++)
        if (strcmp(vs[i].name, vn) == 0) break;
    if (i == *nv) {
        if (*nv == STATS_VIEWS_MAX) { *overflow = true; return; }
        memset(&vs[i], 0, sizeof(vs[i]));
        snprintf(vs[i].name, sizeof(vs[i].name), "%s", vn);
        (*nv)++;
    }
    vs[i].zones++;
    vs[i].udp += z->queries_total - z->tcp_queries;
    vs[i].tcp += z->tcp_queries;
    vs[i].noerror += z->responses_noerror + z->responses_nodata;
    vs[i].nxdomain += z->responses_nxdomain;
    vs[i].servfail += z->responses_servfail;
    vs[i].refused += z->responses_refused;
    vs[i].nodata += z->responses_nodata;
}

static void prom_views(const stats_view_t *vs, size_t nv) {
    prom_family("karidns_view_zones", "gauge", "Zones of the view (each zone in its owner view).");
    for (size_t i = 0; i < nv; i++) { printf("karidns_view_zones{view="); prom_lv(vs[i].name); printf("} %llu\n", ULL(vs[i].zones)); }
    prom_family("karidns_view_queries_total", "counter", "Queries answered for the zones of the view, by transport.");
    for (size_t i = 0; i < nv; i++) {
        printf("karidns_view_queries_total{view="); prom_lv(vs[i].name); printf(",proto=\"udp\"} %llu\n", ULL(vs[i].udp));
        printf("karidns_view_queries_total{view="); prom_lv(vs[i].name); printf(",proto=\"tcp\"} %llu\n", ULL(vs[i].tcp));
    }
    prom_family("karidns_view_responses_total", "counter", "Responses of the zones of the view, by RCODE (NOERROR includes NODATA).");
    for (size_t i = 0; i < nv; i++) {
        const struct { const char *r; uint64_t v; } rows[4] = { { "NOERROR", vs[i].noerror }, { "NXDOMAIN", vs[i].nxdomain }, { "SERVFAIL", vs[i].servfail }, { "REFUSED", vs[i].refused } };
        for (int k = 0; k < 4; k++) {
            printf("karidns_view_responses_total{view="); prom_lv(vs[i].name); printf(",rcode=\"%s\"} %llu\n", rows[k].r, ULL(rows[k].v));
        }
    }
}

static void json_views(const stats_view_t *vs, size_t nv) {
    printf("\"views\":[");
    for (size_t i = 0; i < nv; i++) {
        printf("%s{\"view\":", i ? "," : ""); json_str(vs[i].name);
        printf(",\"zones\":%llu,\"queries\":{\"udp\":%llu,\"tcp\":%llu},\"responses\":{\"NOERROR\":%llu,\"NXDOMAIN\":%llu,\"SERVFAIL\":%llu,\"REFUSED\":%llu},\"nodata_responses\":%llu}",
               ULL(vs[i].zones), ULL(vs[i].udp), ULL(vs[i].tcp), ULL(vs[i].noerror), ULL(vs[i].nxdomain), ULL(vs[i].servfail), ULL(vs[i].refused), ULL(vs[i].nodata));
    }
    printf("]");
}

/* one page: `obspage` with the cursor.  0 = the page is in page[0..*n), *next is the cursor of the following page ("" = the end);
 * 4 = the cursor is stale (the zones were reloaded); other = an exit code with the message printed */
/* T4-L1: the strings of a snapshot from the server end inside their arrays before anything prints them with %s (a damaged or hostile reply
 * must not make karictl read past them); every path that receives snapshots (stats pages, stats of one zone, observatory) calls this */
static void obs_snap_terminate(zone_observatory_snapshot_t *s) {
    s->domain[sizeof(s->domain) - 1] = '\0';
    s->view_name[sizeof(s->view_name) - 1] = '\0';
    s->shared_views[sizeof(s->shared_views) - 1] = '\0';
}

static int stats_fetch_page(const char *conf_path, const char *cli_sock, unsigned long want, const char *pattern, const char *cursor,
                            zone_observatory_snapshot_t *page, unsigned long *n, char *next, size_t next_cap) {
    int rc = 0;
    int sock = karictl_open_session(conf_path, cli_sock, &rc);
    if (sock < 0) return rc;
    char cmd[512], hdr[160];
    snprintf(cmd, sizeof(cmd), "obspage %lu %s %s\n", want, pattern ? pattern : "-", cursor ? cursor : "-");
    if (strlen(cmd) >= sizeof(cmd) - 1) { fprintf(stderr, "karictl: stats: request too long\n"); close(sock); return 2; }
    send(sock, cmd, strlen(cmd), 0);
    if (!ctl_read_line(sock, hdr, sizeof(hdr))) { fprintf(stderr, "karictl: stats: no reply\n"); close(sock); return 3; }
    if (strncmp(hdr, "ERROR cursor is stale", 21) == 0) { close(sock); return 4; }
    if (strncmp(hdr, "ERROR", 5) == 0) { fprintf(stderr, "karictl: stats: %s\n", hdr); close(sock); return 3; }
    char cur[KARIDNS_OBSPAGE_CURSOR_MAX + 8];
    if (sscanf(hdr, "OK %lu %71s", n, cur) != 2 || *n > STATS_PAGE || strlen(cur) >= next_cap) {
        fprintf(stderr, "karictl: stats: invalid reply: %s\n", hdr);
        close(sock);
        return 3;
    }
    snprintf(next, next_cap, "%s", strcmp(cur, "-") == 0 ? "" : cur);
    for (unsigned long i = 0; i < *n; i++) {
        if (!ctl_read_full(sock, &page[i], sizeof(page[i]))) { fprintf(stderr, "karictl: stats: truncated reply\n"); close(sock); return 3; }
        obs_snap_terminate(&page[i]);
    }
    close(sock);
    return 0;
}

static int karictl_stats(const char *conf_path, const char *cli_sock, const stats_opts_t *o) {
    karidns_status_t st;
    karidns_stats_total_t tot;
    int rc = ctl_fetch_struct(conf_path, cli_sock, "status", &st, sizeof(st));
    ipc_ctr_t tls[IPC_CTR_MAX];
    const int ntls = rc == 0 ? tls_fetch(conf_path, cli_sock, tls, IPC_CTR_MAX) : 0;      /* (before the totals: tls_queries()) */
    if (rc == 0) rc = ctl_fetch_struct(conf_path, cli_sock, "stats", &tot, sizeof(tot));
    if (rc != 0) return rc;
    st.version[sizeof(st.version) - 1] = '\0';
    ipc_ctr_t ipc[IPC_CTR_MAX];
    const int nipc = ipc_fetch(conf_path, cli_sock, ipc, IPC_CTR_MAX);
    static plugin_row_t plugins[PLUGIN_ROWS_MAX];
    const int nplugins = plugin_fetch(conf_path, cli_sock, plugins, PLUGIN_ROWS_MAX);

    const bool full = !o->zone && !o->pattern && !o->after && o->limit == 0;   /* every zone: the views can be summed */
    stats_view_t views[STATS_VIEWS_MAX];
    size_t nviews = 0;
    bool views_overflow = false;
    zone_observatory_snapshot_t *page = malloc(sizeof(*page) * STATS_PAGE);
    if (!page) { fprintf(stderr, "karictl: out of memory\n"); return 1; }
    zbuf_t zb;
    memset(&zb, 0, sizeof(zb));

    /* A listing that the zones changed under (a reload built new directories) is started again, three times at the most; the JSON listing is
     * written as it comes and cannot be, so it stops with an error there. */
    for (int attempt = 0; attempt < 3; attempt++) {
        rc = 0;
        nviews = 0;
        views_overflow = false;
        zbuf_free(&zb);
        if (o->json) { printf("{"); json_server(&st, &tot, ipc, nipc, tls, ntls, plugins, nplugins); printf(",\"zones\":["); }
        unsigned long sent = 0;
        bool first_zone = true;
        char cursor[KARIDNS_OBSPAGE_CURSOR_MAX + 8] = "", next[KARIDNS_OBSPAGE_CURSOR_MAX + 8] = "";
        if (o->after) snprintf(cursor, sizeof(cursor), "%s", o->after);
        bool more = false;
        if (o->zone) {   /* one zone: the exact lookup of observatory (the name is canonicalised by the server) */
            int srv_rc = 0;
            int sock = karictl_open_session(conf_path, cli_sock, &srv_rc);
            if (sock < 0) { rc = srv_rc; break; }
            char cmd[1024], hdr[128] = "";
            int cn = snprintf(cmd, sizeof(cmd), "observatory %s%s%s\n", o->zone, o->view ? " " : "", o->view ? o->view : "");
            if (cn < 0 || (size_t)cn >= sizeof(cmd)) {   /* (cut, the line would lose its newline and the server would wait for it) */
                fprintf(stderr, "karictl: stats: the zone and view names are too long\n");
                close(sock);
                rc = 2;
                break;
            }
            send(sock, cmd, (size_t)cn, 0);
            unsigned long n = 0;
            if (!ctl_read_line(sock, hdr, sizeof(hdr)) || strncmp(hdr, "OK ", 3) != 0 || sscanf(hdr, "OK %lu", &n) != 1 || n > 1) {
                fprintf(stderr, "karictl: stats: %s\n", hdr[0] ? hdr : "no reply");
                close(sock);
                rc = 3;
                break;
            }
            if (n == 0) { fprintf(stderr, "karictl: zone %s not found\n", o->zone); close(sock); rc = 3; break; }
            if (!ctl_read_full(sock, &page[0], sizeof(page[0]))) { fprintf(stderr, "karictl: stats: truncated reply\n"); close(sock); rc = 3; break; }
            close(sock);
            obs_snap_terminate(&page[0]);
            if (o->json) json_zone(&page[0]);
            else if (!zbuf_add(&zb, &page[0])) { fprintf(stderr, "karictl: out of memory\n"); rc = 1; }
        }
        unsigned long same_cursor = 0;
        if (!o->zone) do {
            unsigned long want = STATS_PAGE, n = 0;
            if (o->limit && o->limit - sent < want) want = o->limit - sent;
            int prc = stats_fetch_page(conf_path, cli_sock, want, o->pattern, cursor[0] ? cursor : NULL, page, &n, next, sizeof(next));
            if (prc != 0) { rc = prc; break; }
            for (unsigned long i = 0; i < n; i++) {
                if (o->json) { printf("%s", first_zone ? "" : ","); json_zone(&page[i]); first_zone = false; }
                else if (!zbuf_add(&zb, &page[i])) { fprintf(stderr, "karictl: out of memory\n"); rc = 1; break; }
                if (full) stats_view_add(views, &nviews, &views_overflow, &page[i]);
            }
            if (rc) break;
            sent += n;
            same_cursor = (n == 0 && strcmp(cursor, next) == 0) ? same_cursor + 1 : 0;
            if (same_cursor > 2) { fprintf(stderr, "karictl: stats: the server does not move on\n"); rc = 3; break; }
            snprintf(cursor, sizeof(cursor), "%s", next);
            more = cursor[0] != '\0';
        } while (more && (o->limit == 0 || sent < o->limit));
        if (rc == 4 && !o->json && !o->after && attempt < 2) {
            fprintf(stderr, "karictl: the zones were reloaded during the listing; starting again\n");
            continue;
        }
        if (rc == 4) {
            fprintf(stderr, "karictl: stats: the cursor is stale (the zones were reloaded)%s\n", o->json ? "; run the command again" : ": start without --after");
            rc = 3;
        }
        if (rc == 0) {
            bool truncated = more;   /* the limit ended the listing while zones remain */
            if (o->json) {
                printf("]");
                if (full && !views_overflow) { printf(","); json_views(views, nviews); }
                if (truncated) { printf(",\"more\":true,\"after\":"); json_str(cursor); }
                printf("}\n");
            } else {
                prom_server(&st, &tot, ipc, nipc, tls, ntls, plugins, nplugins);
                prom_zones(&zb);
                if (full && !views_overflow) prom_views(views, nviews);
                if (truncated) printf("# more zones: karictl stats --after %s\n", cursor);
            }
        }
        break;
    }
    zbuf_free(&zb);
    free(page);
    return rc;
}

#if defined(KARIDNS_COVERAGE_LINKAGE) && !defined(main)
/* Coverage builds: the tests #include this file with "#define main karictl_main",
 * so the body below is named karictl_main here as well; llvm-cov then merges the
 * counters of every binary that runs it (see karidns_tool_linkage.h). */
int karictl_main(int argc, char **argv);
int main(int argc, char **argv) { return karictl_main(argc, argv); }
#define main karictl_main
#endif

/* ---- karictl support-report (0.8 B4): one local file for a bug report.  Nothing is sent anywhere.  The anonymizer and the redactor are in
 * karictl_report.c; here is what is collected.  The replies come from karictl itself, run in a child process with its output in a pipe, so
 * that the report shows what the commands show and a damaged reply cannot take the report down. ---- */
int main(int argc, char **argv);

#define SR_SECTION_MAX (1u << 20)      /* of one reply */
#define SR_CONF_MAX (16u << 20)        /* of the configuration */
#define SR_ZONES "20"                  /* zones listed by stats */

/* Reads fd to its end and keeps the first SR_SECTION_MAX bytes, whole lines; true: there was more. */
static bool sr_read_reply(int fd, kr_buf_t *out) {
    char buf[8192];
    ssize_t r;
    bool cut = false;
    while ((r = read(fd, buf, sizeof(buf))) > 0 || (r < 0 && errno == EINTR)) {
        if (r <= 0) continue;
        const size_t room = SR_SECTION_MAX - out->len, n = (size_t)r < room ? (size_t)r : room;
        if (!cut) kr_put(out, buf, n);
        cut = cut || n < (size_t)r;
    }
    while (cut && out->len > 0 && out->p[out->len - 1] != '\n') out->len--;      /* (no half name) */
    return cut;
}

/* Runs `karictl <cmd...>` (up to NULL) and puts its output, standard error included, in out (*cut: not all of it).  Returns its exit status, -1
 * when it did not run or was killed. */
static int sr_run(const char *conf_path, const char *cli_sock, const char *const *cmd, kr_buf_t *out, bool *cut) {
    int fds[2];
    *cut = false;
    if (pipe(fds) != 0) return -1;
    fflush(NULL);
    const pid_t pid = fork();
    if (pid == 0) {
        dup2(fds[1], STDOUT_FILENO);
        dup2(fds[1], STDERR_FILENO);
        close(fds[0]);
        close(fds[1]);
        char tmo[16];
        snprintf(tmo, sizeof(tmo), "%d", g_reply_timeout);
        const char *av[16] = { "karictl", "-t", tmo, "-c", conf_path };
        int ac = 5;
        if (cli_sock) { av[ac++] = "-s"; av[ac++] = cli_sock; }
        for (; *cmd && ac < 15; cmd++) av[ac++] = *cmd;
        optind = 1;
        optreset = 1;
        exit(main(ac, (char **)(uintptr_t)av));
    }
    close(fds[1]);
    if (pid > 0) *cut = sr_read_reply(fds[0], out);
    close(fds[0]);
    int st = 0;
    if (pid < 0) return -1;
    while (waitpid(pid, &st, 0) < 0) if (errno != EINTR) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

/* the lines of a reply without those that start with '#' (HELP and TYPE of the Prometheus text, the cursor of the next page) */
static void sr_drop_comments(kr_buf_t *b) {
    size_t o = 0;
    for (size_t i = 0; i < b->len; ) {
        const char *nl = memchr(b->p + i, '\n', b->len - i);
        const size_t l = nl ? (size_t)(nl - (b->p + i)) + 1 : b->len - i;
        if (b->p[i] != '#') { memmove(b->p + o, b->p + i, l); o += l; }
        i += l;
    }
    b->len = o;
}

/* the first SR_CONF_MAX bytes of a regular file; false with errno */
static bool sr_read_conf(const char *path, kr_buf_t *out, bool *cut) {
    const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); errno = EINVAL; return false; }
    char buf[16384];
    ssize_t r = 0;
    while (out->len < SR_CONF_MAX && ((r = read(fd, buf, sizeof(buf))) > 0 || (r < 0 && errno == EINTR))) if (r > 0) kr_put(out, buf, (size_t)r);
    const int e = errno;
    explicit_bzero(buf, sizeof(buf));
    close(fd);
    errno = e;
    *cut = out->len >= SR_CONF_MAX;
    return r >= 0;
}

/* the value of the first statement `word` of a configuration, quoted or not; false: there is none */
static bool sr_conf_value(char *conf, const char *word, char *val, size_t cap) {
    char *p = conf ? karictl_find_word(conf, word) : NULL;
    if (!p) return false;
    p += strspn(p, " \t\r\n");
    const bool q = *p == '"';
    const size_t n = strcspn(p + q, q ? "\"" : " \t\r\n;{}");
    return n > 0 && n < cap && snprintf(val, cap, "%.*s", (int)n, p + q) > 0;
}

static void sr_head(kr_buf_t *rep, const char *title) {
    kr_puts(rep, "\n==== ");
    kr_puts(rep, title);
    kr_puts(rep, " ====\n");
}

static void sr_system(kr_anon_t *a, kr_buf_t *rep) {
    struct utsname u;
    char ident[128] = "", line[1024];
    size_t l = sizeof(ident) - 1;
    int osrel = 0, ncpu = 0, vfree = 0;
    uint64_t swap = 0;
    memset(&u, 0, sizeof(u));
    (void)uname(&u);
    if (sysctlbyname("kern.ident", ident, &l, NULL, 0) != 0) ident[0] = '\0';
    l = sizeof(osrel); if (sysctlbyname("kern.osreldate", &osrel, &l, NULL, 0) != 0) osrel = 0;
    l = sizeof(ncpu); if (sysctlbyname("hw.ncpu", &ncpu, &l, NULL, 0) != 0) ncpu = 0;
    l = sizeof(vfree); if (sysctlbyname("vm.stats.vm.v_free_count", &vfree, &l, NULL, 0) != 0) vfree = 0;
    l = sizeof(swap); if (sysctlbyname("vm.swap_total", &swap, &l, NULL, 0) != 0) swap = 0;
    kr_learn_host(a, u.nodename);
    sr_head(rep, "versions and system");
    snprintf(line, sizeof(line), "karictl: %s\nOpenSSL: %s\nsystem: %s %s %s (osreldate %d, %s kernel)\nhost: ",
             KARIDNS_VERSION, OpenSSL_version(OPENSSL_VERSION), u.sysname, u.release, u.machine, osrel, strcmp(ident, "GENERIC") == 0 ? "GENERIC" : "custom");
    kr_puts(rep, line);
    kr_text(a, u.nodename, strlen(u.nodename), rep);
    snprintf(line, sizeof(line), "\nCPUs: %d\nmemory: %llu bytes, %llu free; swap %llu bytes\n",
             ncpu, (unsigned long long)ma_host_ram(), (unsigned long long)vfree * (unsigned long long)getpagesize(), (unsigned long long)swap);
    kr_puts(rep, line);
}

/* The records and core files a crash left: named with size and time, never read.  They are where karidns writes them: options { directory }, else
 * the directory of the PID file. */
static void sr_crash(kr_anon_t *a, char *conf, kr_buf_t *rep) {
    char dir[1024] = "", path[1200];
    int found = 0;
    if (!sr_conf_value(conf, "directory", dir, sizeof(dir))) {
        if (!sr_conf_value(conf, "pid-file", dir, sizeof(dir)) || !strchr(dir, '/')) snprintf(dir, sizeof(dir), "/var/run/karidns/");
        *strrchr(dir, '/') = '\0';
    }
    sr_head(rep, "crash records");
    for (int i = -1; i <= 9; i++) {      /* karidns.core, karidns.crash, karidns.crash.1 ... .9 */
        struct stat st;
        char line[160], when[32] = "?";
        struct tm tm;
        const int n = i < 0 ? snprintf(path, sizeof(path), "%s/karidns.core", dir) : i == 0 ? snprintf(path, sizeof(path), "%s/karidns.crash", dir)
                                                                                           : snprintf(path, sizeof(path), "%s/karidns.crash.%d", dir, i);
        if (n < 0 || (size_t)n >= sizeof(path) || lstat(path, &st) != 0) continue;
        if (gmtime_r(&st.st_mtime, &tm)) strftime(when, sizeof(when), "%Y-%m-%d %H:%M:%S UTC", &tm);
        kr_path(a, path, rep);
        snprintf(line, sizeof(line), ": %lld bytes, written %s\n", (long long)st.st_size, when);
        kr_puts(rep, line);
        found++;
    }
    kr_puts(rep, found ? "The files are not part of this report. Look at a crash record before you attach it; a core file holds the memory of the server: never attach one.\n"
                       : "none found\n");
}

static bool sr_write_all(int fd, const char *p, size_t n) {
    while (n > 0) {
        const ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return false;
        p += w;
        n -= (size_t)w;
    }
    return true;
}

/* A signal while the report is written: no half report stays. */
static const char *volatile g_sr_path;       /* the file that is being written, or NULL */
static void sr_on_signal(int sig) {
    if (g_sr_path) unlink(g_sr_path);
    signal(sig, SIG_DFL);
    raise(sig);
}

/* Creates the file, writes the report and closes it.  Only now: an interrupt while the server is asked leaves no empty file behind. */
static bool sr_write_file(const char *path, const kr_buf_t *rep) {
    static const int sigs[] = { SIGINT, SIGTERM, SIGHUP };
    struct sigaction old[3], sa;
    char err[1200];
    sigset_t set, before;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sr_on_signal;
    sigemptyset(&set);
    for (size_t i = 0; i < 3; i++) sigaddset(&set, sigs[i]);
    sa.sa_mask = set;
    sigprocmask(SIG_BLOCK, &set, &before);
    const int fd = kr_open_output(path, err, sizeof(err));
    if (fd < 0) {
        sigprocmask(SIG_SETMASK, &before, NULL);
        fprintf(stderr, "karictl: support-report: %s\n", err);
        return false;
    }
    g_sr_path = path;
    for (size_t i = 0; i < 3; i++) {
        sigaction(sigs[i], NULL, &old[i]);
        if (old[i].sa_handler != SIG_IGN) sigaction(sigs[i], &sa, NULL);      /* (nohup) */
    }
    sigprocmask(SIG_SETMASK, &before, NULL);
    bool ok = sr_write_all(fd, rep->p, rep->len);
    int e = errno;
    if (close(fd) != 0 && ok) { ok = false; e = errno; }
    if (!ok) {
        unlink(path);
        fprintf(stderr, "karictl: support-report: %s: %s\n", path, strerror(e));
    }
    g_sr_path = NULL;
    for (size_t i = 0; i < 3; i++) sigaction(sigs[i], &old[i], NULL);
    return ok;
}

/* The answer of `karictl remote show` without what names somebody: peers, fingerprints.  The counters and the limits stay */
static void sr_remote(const kr_buf_t *in, kr_buf_t *rep) {
    static const char *const NAMES[] = { "name", "server-key", "next-server-key", "enrollment-peer", "next-key-unconfirmed", "recovery" };
    for (size_t i = 0; i < in->len;) {
        const char *const l = in->p + i, *const nl = memchr(l, '\n', in->len - i);
        const size_t n = nl ? (size_t)(nl - l) + 1 : in->len - i, w = strcspn(l, " \n");
        bool hide = false;
        for (size_t k = 0; k < sizeof(NAMES) / sizeof(NAMES[0]); k++) hide = hide || (strlen(NAMES[k]) == w && memcmp(l, NAMES[k], w) == 0);
        kr_put(rep, l, hide ? w : n);
        if (hide) kr_puts(rep, " (left out)\n");
        i += n;
    }
}

static int karictl_support_report(const char *argv0, const char *conf_path, const char *cli_sock, int argc, char **argv) {
    static const struct { const char *title; const char *cmd[6]; } sect[] = {
        { "karictl status", { "status", NULL } },
        { "karictl stats --limit " SR_ZONES " (without the comment lines)", { "stats", "--limit", SR_ZONES, NULL } },
        { "karictl ipcstats", { "ipcstats", NULL } },
        { "karictl tlsstats", { "tlsstats", NULL } },
        { "karictl store -k", { "store", "-k", NULL } },
        { "karictl dbstatus", { "dbstatus", NULL } },
        { "karictl plugins", { "plugins", NULL } },
    };
    const char *out_path = NULL, *conf = NULL;
    bool names = false;
    for (int i = 0; i < argc; i++) {
        const char **val = strcmp(argv[i], "-o") == 0 ? &out_path : strcmp(argv[i], "-c") == 0 ? &conf : NULL;
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) { karictl_usage(stdout, argv0); return 0; }
        if (strcmp(argv[i], "--names") == 0) { names = true; continue; }
        if (!val) {
            fprintf(stderr, "karictl: support-report: unknown argument %s\n", argv[i]);
            karictl_usage(stderr, argv0);
            return 2;
        }
        if (i + 1 >= argc || argv[i + 1][0] == '\0') { fprintf(stderr, "karictl: support-report: %s needs a value\n", argv[i]); return 2; }
        *val = argv[++i];
    }
    if (out_path && strcmp(out_path, "-") == 0) { fprintf(stderr, "karictl: support-report: the report goes to a file, not to standard output\n"); return 2; }

    const time_t now = time(NULL);
    struct tm tm;
    char def[64], when[64], err[1200], srv_conf[1024] = "", conf_err[128] = "";
    gmtime_r(&now, &tm);
    strftime(def, sizeof(def), "karidns-support-report-%Y%m%d-%H%M%S.txt", &tm);
    strftime(when, sizeof(when), "%Y-%m-%d %H:%M:%S UTC", &tm);
    if (!out_path) out_path = def;

    kr_buf_t rep = { 0 }, status = { 0 }, text = { 0 };
    bool cut = false, have_conf = false, status_cut = false;
    if (conf && !sr_read_conf(conf, &text, &cut)) {      /* (the one the operator named: no report without it) */
        fprintf(stderr, "karictl: support-report: cannot read %s: %s\n", conf, strerror(errno));
        kr_buf_free(&text);
        return 1;
    }
    have_conf = conf != NULL;
    if (!kr_check_output(out_path, err, sizeof(err))) {      /* (told at once; the file is created when there is something to write) */
        fprintf(stderr, "karictl: support-report: %s\n", err);
        kr_buf_free(&text);
        return 1;
    }
    kr_anon_t *a = kr_anon_new(names);
    const int srv_rc = sr_run(conf_path, cli_sock, sect[0].cmd, &status, &status_cut);
    if (!conf) {                                         /* the file the server runs with, else the default one */
        const char *p = srv_rc == 0 && status.p ? strstr(status.p, "\nconfiguration file: /") : NULL;
        if (p) snprintf(srv_conf, sizeof(srv_conf), "%.*s", (int)strcspn(p + 21, "\n"), p + 21);
        conf = srv_conf[0] ? srv_conf : access(KARIDNS_CONFDIR "/karidns.conf", F_OK) != 0 && access(KARIDNS_SYSCONFDIR "/karidns.conf", F_OK) == 0
                                            ? KARIDNS_SYSCONFDIR "/karidns.conf" : KARIDNS_CONFDIR "/karidns.conf";
        have_conf = sr_read_conf(conf, &text, &cut);
        if (!have_conf) snprintf(conf_err, sizeof(conf_err), "not readable: %s", strerror(errno));
    }

    if (a) {
        if (text.p) kr_learn_config(a, text.p, text.len);          /* (before anything is written: the names and the secrets are known then) */
        kr_puts(&rep, "KariDNS support report, ");
        kr_puts(&rep, when);
        kr_puts(&rep, "\nMade by karictl support-report on this host; nothing was sent anywhere. Read it before you give it to anyone.\n"
                      "Secrets are replaced by [REDACTED]. The comments of the configuration are left out.\n");
        kr_puts(&rep, names ? "NAMES: real zone names, addresses and paths are in this report (--names).\n"
                            : "Names, addresses and paths are pseudonyms: the same one stands for the same name everywhere in this report (zone-001.example, host-001.zone-001.example,\n"
                              "view-001, 192.0.2.1, 2001:db8::1). An address keeps its prefix length, not its place in the network. Loopback addresses are real.\n");
        sr_system(a, &rep);
        for (size_t i = 0; i < sizeof(sect) / sizeof(sect[0]); i++) {
            kr_buf_t b = { 0 };
            char line[96];
            int rc = srv_rc;
            bool more = status_cut;                      /* (known before the comment lines are dropped) */
            sr_head(&rep, sect[i].title);
            if (i > 0 && srv_rc != 0) kr_puts(&rep, "not asked: karictl status failed\n");
            else {
                if (i > 0) rc = sr_run(conf_path, cli_sock, sect[i].cmd, &b, &more);
                kr_buf_t *s = i > 0 ? &b : &status;
                if (strcmp(sect[i].cmd[0], "stats") == 0) sr_drop_comments(s);
                if (s->len) kr_text(a, s->p, s->len, &rep);
                if (s->oom) rep.oom = true;
                if (s->len == 0) kr_puts(&rep, "(no output)\n");
                else if (s->p[s->len - 1] != '\n') kr_puts(&rep, "\n");
                if (more) kr_puts(&rep, "(the rest is left out)\n");
                if (rc != 0) { snprintf(line, sizeof(line), "(exit status %d)\n", rc); kr_puts(&rep, line); }
            }
            kr_buf_free(&b);
        }
        char admin[104] = "";
        if (have_conf && text.p && strstr(text.p, "remote-control")) {
            static const char *const show[] = { "remote", "show", NULL };
            kr_buf_t b = { 0 };
            bool more;
            if (!sr_conf_value(text.p, "admin-socket", admin, sizeof(admin))) snprintf(admin, sizeof(admin), "%s", CTRL_ADMIN_SOCKET);
            sr_head(&rep, "karictl remote show");
            if (sr_run(conf_path, admin, show, &b, &more) == 0) sr_remote(&b, &rep);
            else kr_puts(&rep, "no answer (the remote control channel is not up, or this is not root)\n");
            kr_buf_free(&b);
        }
        sr_head(&rep, "configuration (without the files it includes)");
        kr_puts(&rep, "file: ");
        kr_path(a, conf, &rep);
        kr_puts(&rep, "\n");
        if (have_conf) kr_config(a, text.p ? text.p : "", text.len, &rep);
        else { kr_puts(&rep, conf_err); kr_puts(&rep, "\n"); }
        if (cut) kr_puts(&rep, "\n(the rest is left out: the file is larger than 16 MiB)\n");
        sr_crash(a, text.p, &rep);
        kr_puts(&rep, "\n==== end of the report ====\n");
    }

    int ret = 0;
    if (!a || kr_anon_failed(a) || rep.oom || text.oom || status.oom) { fprintf(stderr, "karictl: support-report: out of memory\n"); ret = 1; }
    else if (!sr_write_file(out_path, &rep)) ret = 1;
    else {
        printf("The report is in %s (mode 0600). Nothing was sent anywhere. Read it before you give it to anyone.\n", out_path);
        if (srv_rc != 0) printf("The server did not answer: the report has no figures of it.\n");
        if (!have_conf) printf("The configuration %s is not in it (%s): run as a user that may read it, or name it with -c.\n", conf, conf_err);
        if (names) printf("It has the real names, addresses and paths (--names).\n");
    }
    kr_anon_free(a);
    kr_buf_free(&rep);
    kr_buf_free(&status);
    kr_buf_free(&text);
    return ret;
}

int main(int argc, char **argv) {
    if (argc >= 2 && (strcmp(argv[1], "-v") == 0 || strcmp(argv[1], "--version") == 0)) {
        printf("karictl %s\n", KARIDNS_VERSION);
        return 0;
    }
    if (argc >= 2 && (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0)) {
        karictl_usage(stdout, argv[0]);
        return 0;
    }
    const char *conf_path = KARIDNS_CONFDIR "/karictl.conf";
    bool conf_path_explicit = false;
    const char *cli_sock_path = NULL;
    int opt;
    while ((opt = getopt(argc, argv, "+c:f:s:t:v")) != -1) {   /* ('+': stop at the command; its own -f is not this one) */
        switch (opt) {
            case 't': {
                char *end = NULL;
                errno = 0;
                long t = strtol(optarg, &end, 10);
                if (errno != 0 || end == optarg || *end != '\0' || t < 1 || t > 86400) {
                    fprintf(stderr, "karictl: -t: '%s' is not a number of seconds from 1 to 86400\n", optarg);
                    return 2;
                }
                g_reply_timeout = (int)t;
                break;
            }
            case 'c':
            case 'f':
                conf_path = optarg;
                conf_path_explicit = true;
                break;
            case 's':
                cli_sock_path = optarg;
                break;
            case 'v':
                printf("karictl %s\n", KARIDNS_VERSION);
                return 0;
            default:
                karictl_usage(stderr, argv[0]);
                return 2;
        }
    }
    if (optind >= argc) {
        karictl_usage(stderr, argv[0]);
        return 2;
    }
    /* notify / retransfer / zonestatus need a zone name; without one the server could only answer "unknown command" */
    if (optind + 1 >= argc && (strcmp(argv[optind], "notify") == 0 || strcmp(argv[optind], "retransfer") == 0 ||
                               strcmp(argv[optind], "zonestatus") == 0 || strcmp(argv[optind], "rollback") == 0)) {
        fprintf(stderr, "karictl: %s needs a zone name\n", argv[optind]);
        karictl_usage(stderr, argv[0]);
        return 2;
    }

    if (strcmp(argv[optind], "tsig-keygen") == 0) {
        const char *keyname = "transfer-key";
        if (optind + 1 < argc) keyname = argv[optind + 1];

        unsigned char rand_bytes[32];
        if (RAND_bytes(rand_bytes, sizeof(rand_bytes)) != 1) {
            fprintf(stderr, "Failed to generate random bytes\n");
            return 1;
        }

        char b64_key[64];
        EVP_EncodeBlock((unsigned char *)b64_key, rand_bytes, sizeof(rand_bytes));

        printf("key \"%s\" {\n", keyname);
        printf("  algorithm hmac-sha256;\n");
        printf("  secret \"%s\";\n", b64_key);
        printf("};\n");
        return 0;
    }

    if (!conf_path_explicit && access(conf_path, F_OK) != 0 && access(KARIDNS_SYSCONFDIR "/karictl.conf", F_OK) == 0) {
        conf_path = KARIDNS_SYSCONFDIR "/karictl.conf";
    }

    if (strcmp(argv[optind], "remote") == 0) {           /* with karidns-ctrl, on a socket of its own: -s, `admin-socket "PATH";` of karictl.conf, or the default */
        char *const conf = cli_sock_path || access(conf_path, R_OK) != 0 ? NULL : karictl_read_conf_checked(conf_path);
        char *const named = extract_socket_from_text(conf, "admin-socket");
        if (conf) explicit_bzero(conf, strlen(conf));
        free(conf);
        const int rc = karictl_remote(cli_sock_path ? cli_sock_path : named ? named : CTRL_ADMIN_SOCKET, g_reply_timeout, argc - optind - 1, argv + optind + 1);
        free(named);
        return rc;
    }
    if (strcmp(argv[optind], "support-report") == 0)     /* [-o FILE] [-c CONFIG] [--names]  (-c here is karidns.conf; the -c before the command is karictl.conf) */
        return karictl_support_report(argv[0], conf_path, cli_sock_path, argc - optind - 1, argv + optind + 1);

    if (strcmp(argv[optind], "stats") == 0) {
        /* karictl stats [-f prometheus|json] [zone [view]] [--zones PATTERN] [--limit N] [--after CURSOR]  (-f here is the
         * format; the -f before the command is the configuration file) */
        stats_opts_t so;
        memset(&so, 0, sizeof(so));
        int npos = 0;
        for (int i = optind + 1; i < argc; i++) {
            const char *a = argv[i];
            const char *name = NULL, *val = NULL;
            if (strcmp(a, "-f") == 0 || strcmp(a, "--format") == 0) name = "format";
            else if (strncmp(a, "--format=", 9) == 0) { name = "format"; val = a + 9; }
            else if (strcmp(a, "--zones") == 0) name = "zones";
            else if (strcmp(a, "--limit") == 0) name = "limit";
            else if (strcmp(a, "--after") == 0) name = "after";
            else if (a[0] == '-' && a[1] != '\0') {
                fprintf(stderr, "karictl: stats: unknown option %s\n", a);
                karictl_usage(stderr, argv[0]);
                return 2;
            } else {
                if (npos == 0) so.zone = a;
                else if (npos == 1) so.view = a;
                else { fprintf(stderr, "karictl: stats: too many arguments\n"); karictl_usage(stderr, argv[0]); return 2; }
                if (!karictl_word_ok(a)) {
                    fprintf(stderr, "karictl: stats: the zone and view names must not be empty or contain white space or control characters (write a space in a name as \\032)\n");
                    return 2;
                }
                npos++;
                continue;
            }
            if (!val) {
                if (i + 1 >= argc) { fprintf(stderr, "karictl: stats: %s needs a value\n", a); return 2; }
                val = argv[++i];
            }
            if (!karictl_word_ok(val)) {
                fprintf(stderr, "karictl: stats: the %s value must not be empty or contain white space (write a space in a name as \\032)\n", name);
                return 2;
            }
            if (strcmp(name, "format") == 0) {
                if (strcmp(val, "json") == 0) so.json = true;
                else if (strcmp(val, "prometheus") == 0) so.json = false;
                else { fprintf(stderr, "karictl: stats: the format is prometheus or json\n"); return 2; }
            } else if (strcmp(name, "zones") == 0) {
                so.pattern = val;
            } else if (strcmp(name, "limit") == 0) {
                char *end = NULL;
                unsigned long lv = strtoul(val, &end, 10);
                if (*end != '\0' || lv == 0 || val[0] == '-') { fprintf(stderr, "karictl: stats: --limit needs a number of zones above 0\n"); return 2; }
                so.limit = lv;
            } else {
                so.after = val;
            }
        }
        if (so.zone && (so.pattern || so.limit || so.after)) {
            fprintf(stderr, "karictl: stats: a zone name cannot be combined with --zones, --limit or --after\n");
            return 2;
        }
        return karictl_stats(conf_path, cli_sock_path, &so);
    }

    /* The control line: the words separated by one space, then a newline.  T4-L2: as on the stats and store paths, every word is checked
     * before anything is sent: a space, a newline or another control character inside an argument would make other words (or another line)
     * of it, an empty one would shift the rest, and a line too long or with more words than any command takes is an error, not cut. */
    char cmd_msg[512];
    {
        const bool is_store = strcmp(argv[optind], "store") == 0;   /* store [-j | -k] [zone <name> [view]]: every word goes on; store compact | checkpoint | scrub start|stop change the store: the command `storeop` */
        const bool op = is_store && optind + 1 < argc && (strcmp(argv[optind + 1], "compact") == 0 || strcmp(argv[optind + 1], "checkpoint") == 0 || strcmp(argv[optind + 1], "scrub") == 0);
        if (!is_store && argc - optind > 4) {                         /* the longest: reload <zone> <view> force */
            fprintf(stderr, "karictl: %s: too many arguments\n", argv[optind]);
            karictl_usage(stderr, argv[0]);
            return 2;
        }
        size_t ml = 0;
        for (int ai = optind; ai < argc; ai++) {
            const char *w = (ai == optind && op) ? "storeop" : argv[ai];
            if (!karictl_word_ok(w)) {
                fprintf(stderr, "karictl: %s: an argument must not be empty or contain white space or control characters (write a space in a name as \\032)\n", argv[optind]);
                return 2;
            }
            int n = snprintf(cmd_msg + ml, sizeof(cmd_msg) - ml, "%s%s", ai == optind ? "" : " ", w);
            if (n < 0 || (size_t)n >= sizeof(cmd_msg) - ml - 1) {
                fprintf(stderr, "karictl: %s: the command is longer than %zu bytes\n", argv[optind], sizeof(cmd_msg) - 2);
                return 2;
            }
            ml += (size_t)n;
        }
        cmd_msg[ml++] = 0x0a;
        cmd_msg[ml] = 0;
    }

    int rc = 0;
    int sock = karictl_open_session(conf_path, cli_sock_path, &rc);
    if (sock < 0) return rc;
    char buf[2048];                                     /* (the status reply: "OK " and karidns_status_t, 0.8 K6 made it longer than 1024 octets) */
    ssize_t r;

    send(sock, cmd_msg, strlen(cmd_msg), 0);

    if (strcmp(argv[optind], "status") == 0) {
        size_t expected_len = 3 + sizeof(karidns_status_t);
        _Static_assert(3 + sizeof(karidns_status_t) < sizeof(buf), "the status reply must fit buf (with the NUL the error path puts after it)");
        size_t total = 0;
        while (total < expected_len) {
            r = ctl_recv(sock, buf + total, sizeof(buf) - total);
            if (r <= 0) break;
            total += r;
        }
        if (total == expected_len && strncmp(buf, "OK ", 3) == 0) {   /* (the reply is "OK " and the structure, no more: a longer one is another version) */
            karidns_status_t st;
            memcpy(&st, buf + 3, sizeof(st));
            st.version[sizeof(st.version) - 1] = '\0';
            st.hostname[sizeof(st.hostname) - 1] = '\0';
            st.os_name[sizeof(st.os_name) - 1] = '\0';
            st.os_release[sizeof(st.os_release) - 1] = '\0';
            st.machine[sizeof(st.machine) - 1] = '\0';
            st.config_file[sizeof(st.config_file) - 1] = '\0';

            /* T-11: time_t にミリ秒は無く、strftime() は %03d を知らないので秒までにする */
            char boot_str[64], config_str[64];
            struct tm tm_info;
            /* (a time the local time cannot represent, from a damaged reply: localtime_r() fails and strftime() must not get a NULL) */
            if (!localtime_r(&st.boot_time, &tm_info) || strftime(boot_str, sizeof(boot_str), "%d-%b-%Y %H:%M:%S", &tm_info) == 0)
                snprintf(boot_str, sizeof(boot_str), "invalid (%lld)", (long long)st.boot_time);
            if (!localtime_r(&st.last_configured_time, &tm_info) || strftime(config_str, sizeof(config_str), "%d-%b-%Y %H:%M:%S", &tm_info) == 0)
                snprintf(config_str, sizeof(config_str), "invalid (%lld)", (long long)st.last_configured_time);

            /* D-12: バージョン、ホスト名、OS、CPU 数はサーバーが返した値 */
            printf("version: KariDNS %s (Authoritative)\n", st.version);
            printf("running on %s: %s %s %s\n", st.hostname, st.os_name, st.machine, st.os_release);
            printf("boot time: %s\n", boot_str);
            printf("last configured: %s\n", config_str);
            printf("configuration file: %s\n", st.config_file[0] ? st.config_file : "(unknown)");
            printf("CPUs found: %d\n", st.ncpus);
            printf("worker threads: %d\n", st.worker_threads);
            printf("number of zones: %d (0 automatic)\n", st.num_zones);
            printf("debug level: %d\n", st.debug_level);   /* (where rndc status prints it) */
            printf("xfers running: %d\n", st.xfers_running);
            printf("query logging is %s\n", st.query_logging ? "ON" : "OFF");
            printf("response logging is %s\n", st.response_logging ? "ON" : "OFF");
            printf("tcp clients: %d (High-water: %d)\n", st.tcp_clients, st.tcp_high_water);
            /* D1a: what the zone versions hold (image, glue, IXFR differences); "retired" = replaced, not freed yet (a reader may hold it) */
            printf("zone versions and IXFR deltas, database zones: %llu bytes resident, %llu bytes retired\n",
                   (unsigned long long)st.db_bytes_resident, (unsigned long long)st.db_bytes_retired);
            printf("zone versions and IXFR deltas, other zones: %llu bytes resident, %llu bytes retired\n",
                   (unsigned long long)st.other_bytes_resident, (unsigned long long)st.other_bytes_retired);
            /* the versions zones keep for 'karictl rollback' (rollback-window): not served, freed when the window is over or the memory-limit needs the room */
            printf("zone versions kept for rollback: database zones %llu bytes, other zones %llu bytes\n",
                   (unsigned long long)st.db_bytes_previous, (unsigned long long)st.other_bytes_previous);
            /* 0.7 (R1): what waits to be freed because a reader still holds it */
            printf("retired zone snapshots waiting: %llu (oldest %llu ms)\n", (unsigned long long)st.reclaim_snapshots_waiting,
                   (unsigned long long)st.reclaim_oldest_age_ms);
            printf("retired zone versions waiting: %llu\n", (unsigned long long)st.reclaim_zone_versions_waiting);
            printf("reclaim warnings (snapshot held over 60 s): %llu\n", (unsigned long long)st.reclaim_warnings);
            /* 0.7 (secondary store 4.5): secondaries past their expire deadline (the gauges of the control thread's last walk of the secondaries) */
            printf("secondaries expired: %llu (%llu serving stale, %llu SERVFAIL)\n", (unsigned long long)st.secondaries_expired,
                   (unsigned long long)st.secondaries_expired_stale, (unsigned long long)st.secondaries_expired_servfail);
            printf("queries not answered while their data was being loaded (not-ready-answer drop): %llu\n", (unsigned long long)st.not_ready_dropped);
            /* 0.8 K6: the state of the initial load of the database (no line without a database block) */
            if (st.db_state == KARIDNS_DB_STATE_STARTING) {
                if (st.db_zones_unread)         /* (the zones the zone store lists and has no body of yet: 0 without the store, where there is nothing to say) */
                    printf("database: starting for %.1f s (%llu zone(s) without a body yet; %llu queries not answered so far)\n", (double)st.db_state_ms / 1000.0,
                           (unsigned long long)st.db_zones_unread, (unsigned long long)st.db_start_dropped);
                else
                    printf("database: starting for %.1f s (%llu queries not answered so far)\n", (double)st.db_state_ms / 1000.0, (unsigned long long)st.db_start_dropped);
            } else if (st.db_state == KARIDNS_DB_STATE_READY) {
                printf("database: ready (the start took %.1f s; %llu queries were not answered during it; %llu zone(s) without a body yet are fetched on demand)\n",
                       (double)st.db_state_ms / 1000.0, (unsigned long long)st.db_start_dropped, (unsigned long long)st.db_zones_unread);
            }
            /* 0.8: the first fill of the zone store is not on disk (no line when it is, or without a store) */
            if (st.store_fill >= KARIDNS_FILL_RUNS)
                printf("zone store: first fill not on disk yet%s (karictl store says more)\n",
                       st.store_fill == KARIDNS_FILL_RUNS ? ", it runs" : st.store_fill == KARIDNS_FILL_BLOCKED ? ", its last checkpoint cannot be written" : ", it is being written");
            printf("server is up and running%s\n", st.frontend_alive ? "" : " (Frontend is down)");
            
            printf("\n--- Security & Rate Limit Stats ---\n");
            printf("RRL dropped: %lu\n", st.rrl_dropped);
            printf("RRL slipped: %lu\n", st.rrl_slipped);
            printf("EDE Prohibited (18): %lu\n", st.ede_proh);
            printf("EDE NotAuthoritative (20): %lu\n", st.ede_na);
            printf("EDE NotSupported (21): %lu\n", st.ede_ns);
            printf("EDE Other: %lu\n", st.ede_oth);
            printf("dnstap truncated: %lu\n", (unsigned long)st.dnstap_truncated);
            /* 0.7: recorded but not delivered to the collector; the link */
            printf("dnstap dropped (queue full): %llu\n", (unsigned long long)st.dnstap_dropped_queue_full);
            printf("dnstap dropped (not connected): %llu\n", (unsigned long long)st.dnstap_dropped_not_connected);
            printf("dnstap connected: %s\n", st.dnstap_link == KARIDNS_DNSTAP_LINK_UP ? "yes"
                                             : st.dnstap_link == KARIDNS_DNSTAP_LINK_DOWN ? "no" : "no (not configured)");
            printf("dnstap reconnects: %llu\n", (unsigned long long)st.dnstap_reconnects);
            {   /* 0.7: queries and replies lost between the routers and the workers (ipcstats has each place) */
                ipc_ctr_t ipc[IPC_CTR_MAX];
                const int nipc = ipc_fetch(conf_path, cli_sock_path, ipc, IPC_CTR_MAX);
                for (int i = 0; i < nipc; i++)
                    if (strcmp(ipc[i].name, "dropped.total") == 0) printf("IPC dropped (router/worker queues, see karictl ipcstats): %llu\n", ipc[i].v);
            }
            {   /* 0.8 A3: DNS over TLS (no line without a listener) */
                ipc_ctr_t tls[IPC_CTR_MAX];
                const int n = ctr_fetch(conf_path, cli_sock_path, "tlsstats\n", "tls.", tls, IPC_CTR_MAX);
                if (ctr_get(tls, n, "off")) printf("DNS over TLS: OFF since the server came back after a crash (the log says why, tls.off); restart the server when that is repaired\n");
                if (ctr_get(tls, n, "enabled")) {
                    char why[200];
                    tls_down_text(tls, n, why, sizeof(why));
                    if (ctr_get(tls, n, "running")) printf("DNS over TLS: running");
                    else printf("DNS over TLS: DOWN, karidns-tls does not run: %s (the log has more, tls.*); it is started again soon", why);
                    printf(", %llu connection(s) open, %llu handshakes (%llu failed), %llu connection(s) refused, %llu queries\n", ctr_get(tls, n, "active"), ctr_get(tls, n, "handshakes"),
                           ctr_get(tls, n, "handshake_errors"), ctr_get(tls, n, "refused"), ctr_get(tls, n, "queries"));
                    printf("DNS over TLS certificates loaded: %llu (%llu refused); starts of karidns-tls: %llu", ctr_get(tls, n, "reloads"), ctr_get(tls, n, "reload_errors"),
                           ctr_get(tls, n, "starts"));
                    if (ctr_get(tls, n, "running") && ctr_get(tls, n, "down_why")) printf(" (before the last one: %s)", why);
                    printf("\n");
                    if (ctr_get(tls, n, "listeners_down") > 0) printf("DNS over TLS: %llu listener(s) WITHOUT A CERTIFICATE close every connection (see the log)\n", ctr_get(tls, n, "listeners_down"));
                    if (ctr_get(tls, n, "listeners_closed") > 0) printf("DNS over TLS: %llu listener(s) NOT OPEN since the server came back after a crash; tried again every 10 s (see the log)\n", ctr_get(tls, n, "listeners_closed"));
                }
                if (ctr_get(tls, n, "peers.off")) printf("TLS to primaries and NOTIFY targets: OFF since the server came back after a crash (tls.off in the log); restart the server when that is repaired\n");
                if (ctr_get(tls, n, "peers.enabled")) {
                    printf("TLS to primaries and NOTIFY targets: %s, %llu connection(s) open, %llu handshakes (%llu failed); starts of karidns-tls: %llu\n",
                           ctr_get(tls, n, "peers.running") ? "running" : "DOWN, karidns-tls does not run (see the log); it is started again soon", ctr_get(tls, n, "peers.active"),
                           ctr_get(tls, n, "peers.handshakes"), ctr_get(tls, n, "peers.handshake_errors"), ctr_get(tls, n, "peers.starts"));
                    if (ctr_get(tls, n, "peers.unusable") > 0) printf("TLS to primaries and NOTIFY targets: %llu tls statement(s) CANNOT BE USED (see the log)\n", ctr_get(tls, n, "peers.unusable"));
                }
            }
            printf("-----------------------------------\n");
        } else {
            /* D-13: ERROR 応答や長さの合わない応答は失敗 (終了コード 3) */
            if (total >= sizeof(buf)) total = sizeof(buf) - 1;
            buf[total] = '\0';
            if (strncmp(buf, "ERROR", 5) == 0)
                printf("%s", buf);
            else
                fprintf(stderr, "Invalid status response (%zu bytes, expected %zu; karictl and karidns versions differ?)\n",
                        total, expected_len);
            close(sock);
            return 3;
        }
    } else if (strcmp(argv[optind], "plugins") == 0) {
        /* 0.8 A2: the lines of the server, as they are (the server closes the connection after the reply) */
        static char pbuf[PLUGIN_ROWS_MAX * 420 + 64];
        size_t total = 0;
        while (total < sizeof(pbuf) - 1) {
            r = ctl_recv(sock, pbuf + total, sizeof(pbuf) - 1 - total);
            if (r <= 0) break;
            total += (size_t)r;
        }
        pbuf[total] = '\0';
        printf("%s", pbuf);
        if (total == 0 || strncmp(pbuf, "ERROR", 5) == 0) {
            close(sock);
            return 3;
        }
    } else if (strcmp(argv[optind], "replstatus") == 0) {
        /* 0.8 B3: a line for each feed, "take|give FEED STATE ...".  1: one of them is not ok, for monitoring */
        static char qbuf[32768];
        size_t total = 0;
        while (total < sizeof(qbuf) - 1) {
            r = ctl_recv(sock, qbuf + total, sizeof(qbuf) - 1 - total);
            if (r <= 0) break;
            total += (size_t)r;
        }
        qbuf[total] = '\0';
        printf("%s", qbuf);
        if (total == 0 || strncmp(qbuf, "ERROR", 5) == 0) {
            close(sock);
            return 3;
        }
        for (const char *l = qbuf; *l; l += strcspn(l, "\n"), l += *l == '\n') {
            char side[8], feed[64], state[16];
            if (sscanf(l, "%7s %63s %15s", side, feed, state) == 3 && (strcmp(side, "take") == 0 || strcmp(side, "give") == 0) && strcmp(state, "ok") != 0) {
                close(sock);
                return 1;
            }
        }
    } else if (strcmp(argv[optind], "ipcstats") == 0 || strcmp(argv[optind], "tlsstats") == 0) {
        /* the lines "ipc.<name>=<n>" ("tls.<name>=<n>") of the server, as they are (the server closes the connection after the reply) */
        char ibuf[65536];         /* (0.7: eight ipcworker lines per worker, up to 128: queries, stolen, lent, the admission counters) */
        size_t total = 0;
        while (total < sizeof(ibuf) - 1) {
            r = ctl_recv(sock, ibuf + total, sizeof(ibuf) - 1 - total);
            if (r <= 0) break;
            total += (size_t)r;
        }
        ibuf[total] = '\0';
        printf("%s", ibuf);
        if (total == 0 || strncmp(ibuf, "ERROR", 5) == 0) {
            close(sock);
            return 3;
        }
    } else if (strcmp(argv[optind], "dbstatus") == 0) {
        /* the reply is text of any length; the server closes the connection after it */
        char dbuf[16384];
        size_t total = 0;
        while (total < sizeof(dbuf) - 1) {
            r = ctl_recv(sock, dbuf + total, sizeof(dbuf) - 1 - total);
            if (r <= 0) break;
            total += (size_t)r;
        }
        dbuf[total] = '\0';
        printf("%s", dbuf);
        if (total == 0 || strncmp(dbuf, "ERROR", 5) == 0) {
            close(sock);
            return 3;
        }
    } else if (strcmp(argv[optind], "store") == 0) {
        /* 0.7 WP5: the reply is text, JSON (-j) or key=value lines (-k) of up to 32 KiB; the server closes the connection after it.  On ZFS
         * the ARC figures are added here (the server's sandbox cannot read them). */
        static char sbuf[65536];
        size_t total = 0;
        while (total < sizeof(sbuf) - 1) {
            r = ctl_recv(sock, sbuf + total, sizeof(sbuf) - 1 - total);
            if (r <= 0) break;
            total += (size_t)r;
        }
        sbuf[total] = '\0';
        close(sock);
        if (total == 0) {
            fprintf(stderr, "karictl: store: the server sent no reply\n");
            return 3;
        }
        if (strncmp(sbuf, "ERROR", 5) == 0) {
            printf("%s", sbuf);
            return 3;
        }
        int sfmt = 0;
        for (int ai = optind + 1; ai < argc; ai++) {
            if (strcmp(argv[ai], "zone") == 0) break;
            if (strcmp(argv[ai], "-j") == 0) sfmt = 1;
            else if (strcmp(argv[ai], "-k") == 0) sfmt = 2;
        }
        const char *arc_mark = sfmt == 1 ? "\"store.cache.kind\":\"arc\"" : sfmt == 2 ? "store.cache.kind=arc\n" : "\n  kind = arc\n";
        if (strstr(sbuf, arc_mark)) {
            karictl_store_add_arc(sbuf, sizeof(sbuf), &total, sfmt);
            karictl_store_add_arc_sum(sbuf, sizeof(sbuf), &total, sfmt);
        }
        fwrite(sbuf, 1, total, stdout);
        return 0;
    } else if (strcmp(argv[optind], "observatory") == 0) {
        size_t total = 0;
        while (total < sizeof(buf) - 1) {
            r = ctl_recv(sock, buf + total, 1);
            if (r <= 0) break;
            total += r;
            if (buf[total - 1] == '\n') break;
        }
        buf[total] = '\0';
        if (strncmp(buf, "ERROR", 5) == 0) {
            printf("%s", buf);
            close(sock);
            return 3;
        }
        uint32_t count = 0;
        if (sscanf(buf, "OK %u", &count) != 1) {
            printf("Invalid response: %s", buf);
            close(sock);
            return 3;
        }
        if (count == 0) {
            printf("No matching zones found.\n");
        } else {
            for (uint32_t i = 0; i < count; i++) {
                zone_observatory_snapshot_t snap;
                size_t got = 0;
                while (got < sizeof(snap)) {
                    ssize_t n = ctl_recv(sock, (char *)&snap + got, sizeof(snap) - got);
                    if (n <= 0) break;
                    got += n;
                }
                if (got < sizeof(snap)) {
                    fprintf(stderr, "Truncated observatory response\n");
                    close(sock);
                    return 3;
                }
                obs_snap_terminate(&snap);
                char notify_time_str[64] = "never";
                if (snap.last_notify_time > 0) {
                    time_t t = (time_t)snap.last_notify_time;
                    struct tm tm_n;
                    /* (a time stamp the local time cannot represent, from a damaged reply: localtime() would return NULL) */
                    if (!localtime_r(&t, &tm_n) || strftime(notify_time_str, sizeof(notify_time_str), "%Y-%m-%d %H:%M:%S", &tm_n) == 0)
                        snprintf(notify_time_str, sizeof(notify_time_str), "invalid (%lld)", (long long)snap.last_notify_time);
                }
                char transfer_time_str[64] = "never";
                if (snap.last_transfer_time > 0) {
                    time_t t = (time_t)snap.last_transfer_time;
                    struct tm tm_x;
                    if (!localtime_r(&t, &tm_x) || strftime(transfer_time_str, sizeof(transfer_time_str), "%Y-%m-%d %H:%M:%S", &tm_x) == 0)
                        snprintf(transfer_time_str, sizeof(transfer_time_str), "invalid (%lld)", (long long)snap.last_transfer_time);
                }

                if (snap.shared_views[0])   /* in-view: one entry for the zone, in its owner view, and the views it is shared to */
                    printf("Zone: %s (view: %s, shared to views: %s)\n", snap.domain, snap.view_name[0] ? snap.view_name : "default",
                           snap.shared_views);
                else
                    printf("Zone: %s (view: %s)\n", snap.domain, snap.view_name[0] ? snap.view_name : "default");
                printf("  Role:                  %s\n", snap.is_secondary ? "secondary" : "primary");
                printf("  SOA Serial:            %u\n", snap.soa_serial);
                printf("  Queries Total:         %lu (TCP: %lu)\n", (unsigned long)snap.queries_total, (unsigned long)snap.tcp_queries);
                printf("  Responses:             NOERROR=%lu NXDOMAIN=%lu NODATA=%lu SERVFAIL=%lu REFUSED=%lu\n",
                       (unsigned long)snap.responses_noerror, (unsigned long)snap.responses_nxdomain, (unsigned long)snap.responses_nodata,
                       (unsigned long)snap.responses_servfail, (unsigned long)snap.responses_refused);
                printf("  EDNS / Extensions:     EDNS=%lu DO=%lu ECS=%lu\n",
                       (unsigned long)snap.edns_queries, (unsigned long)snap.dnssec_do_queries, (unsigned long)snap.ecs_queries);
                printf("  Rate Limiting:         Dropped=%lu Slipped=%lu\n",
                       (unsigned long)snap.rrl_dropped, (unsigned long)snap.rrl_slipped);
                if (snap.is_secondary) {
                    printf("  Transfers (In):        AXFR=%lu IXFR=%lu (Last: %s) Failed-refreshes=%lu\n",
                           (unsigned long)snap.axfr_success, (unsigned long)snap.ixfr_success, transfer_time_str,
                           (unsigned long)snap.xfer_failed);
                } else {
                    printf("  NOTIFY (Out):          Sent=%lu Configured-Slaves=%u (Last: %s)\n",
                           (unsigned long)snap.notify_sent, snap.slaves_configured, notify_time_str);
                }
                if (snap.wirecache_enabled) {
                    unsigned long wc_total = (unsigned long)snap.wirecache_hits + (unsigned long)snap.wirecache_misses;
                    double hit_rate_overall = wc_total > 0 ? (100.0 * snap.wirecache_hits / wc_total) : 0.0;
                    double hit_rate_noerror = snap.responses_noerror > 0 ? (100.0 * snap.wirecache_hits / snap.responses_noerror) : 0.0;
                    double attempt_rate = snap.queries_total > 0 ? (100.0 * wc_total / snap.queries_total) : 0.0;

                    long long other_noerror_misses = (long long)snap.wirecache_misses
                                                      - (long long)snap.responses_nxdomain
                                                      - (long long)snap.responses_nodata;
                    if (other_noerror_misses < 0) other_noerror_misses = 0; // 概算のズレで負値になった場合の保険

                    printf("  WireCache:             Hits=%lu Misses=%lu (shared response cache)\n",
                           (unsigned long)snap.wirecache_hits, (unsigned long)snap.wirecache_misses);
                    printf("                         HitRate: overall=%.1f%% / of-NOERROR=%.1f%% / cache-attempt-rate=%.1f%%\n",
                           hit_rate_overall, hit_rate_noerror, attempt_rate);
                    printf("                         Miss breakdown (approx): NXDOMAIN=%lu NODATA=%lu other-NOERROR=%lld\n",
                           (unsigned long)snap.responses_nxdomain, (unsigned long)snap.responses_nodata, other_noerror_misses);
                } else {
                    printf("  WireCache:             disabled for this zone\n");
                }
                if (i + 1 < count) printf("\n");
            }
        }
    } else {
        r = ctl_recv(sock, buf, sizeof(buf) - 1);
        if (r > 0) {
            buf[r] = '\0';
            printf("%s", buf);
            if (strncmp(buf, "ERROR", 5) == 0) {
                close(sock);
                return 3;
            }
        } else if (g_timeout_told) {
            /* the command was given and nobody says how it ended: that is no success */
            if (strcmp(argv[optind], "reload") == 0 || strcmp(argv[optind], "reconfig") == 0)
                fprintf(stderr, "karictl: the server goes on with the reload; its log says how it ends\n");
            close(sock);
            return 1;
        }
    }

    close(sock);
    return 0;
}
