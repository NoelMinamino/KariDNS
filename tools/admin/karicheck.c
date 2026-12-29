#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdarg.h>
#include <errno.h>
#include <ctype.h>
#include "dns_config_parser.h"
#include "dns_zone_parser.h"
#include "dns_utils.h"
#include "dns_wire.h"
#include "dns_zone_lint.h"
#include "dns_zone_image.h"
#include "dns_zone_krs.h"
#include "dns_zone_settings.h"
#include "dns_diag.h"
#include "dns_db_checkproto.h"
#include "dns_mem_advice.h"
#include "dns_cidr.h"
#include "dns_tsig_acl.h"
#include "dns_log.h"
#undef syslog   /* karicheck calls no syslog() of its own; dns_log.h is here for klog_set_hook() */
#include <sys/stat.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <limits.h>
#include <pwd.h>
#include <grp.h>
#include <sys/wait.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/resource.h>
#if defined(__FreeBSD__)
#include <sys/param.h>
#include <sys/mount.h>
#include <sys/sysctl.h>
#endif
#include <sys/socket.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/sha.h>
#include "karidns_tool_linkage.h"
#include "tls_ctx.h"
#include "tls_msg.h"
#include "tls_sysca.h"

/* the klog hook of karicheck (main()): the syslog lines of the shared code are dropped */
static void karicheck_klog_drop(int cat, int prio, const char *fmt, va_list ap, int saved_errno) {
    (void)cat;
    (void)prio;
    (void)fmt;
    (void)ap;
    (void)saved_errno;
}

// Stub for open_via_dir_cache used by dns_config_parser.c
int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)mode;
    (void)writable;
    return open(path, flags);
}

/* true (and an error) when the text holds a NUL byte */
KARIDNS_TOOL_FN bool kc_nul_byte(const char *buf, size_t len, const char *shown) {
    const char *nul = len ? memchr(buf, '\0', len) : NULL;
    if (!nul) return false;
    dns_diag(DIAG_ERROR, DC_IO_NUL_BYTE, shown, 0, "%s contains a NUL byte (at offset %zu); the server refuses such a file\n", shown,
             (size_t)(nul - buf));
    return true;
}

// Helper to read entire file
KARIDNS_TOOL_FN char *read_file_or_die(const char *path, bool *out_failed) {
    FILE *f = fopen(path, "r");
    if (!f) {
        if (out_failed) *out_failed = true;
        dns_diag(DIAG_ERROR, DC_IO_OPEN, path, 0, "Could not open file: %s (%s)\n", path, strerror(errno));
        return NULL;
    }
    /* A directory (or FIFO/device) opens fine on some systems, but its ftell()
     * result is meaningless (e.g. LONG_MAX for a directory on Linux), which
     * would overflow the "len + 1" allocation below. Require a regular file. */
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode)) {
        fclose(f);
        if (out_failed) *out_failed = true;
        dns_diag(DIAG_ERROR, DC_IO_NOT_REGULAR, path, 0, "Not a regular file: %s\n", path);
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (len < 0) {
        fclose(f);
        if (out_failed) *out_failed = true;
        dns_diag(DIAG_ERROR, DC_IO_READ, path, 0, "Could not read file: %s\n", path);
        return NULL;
    }
    /* 0.7 (audit Low): no larger than the server reads a configuration or zone file (read_entire_file(), server_load_file_cb()).  Checked
     * on the size the buffer is made for, and at most that much is read: a file that grows after this is read as the size it had here. */
    if ((uint64_t)len > (uint64_t)KARIDNS_MAX_CONFIG_FILE_SIZE) {
        fclose(f);
        if (out_failed) *out_failed = true;
        dns_diag(DIAG_ERROR, DC_IO_FILE_TOO_LARGE, path, 0, "%s is larger than %lld bytes (the largest file the server reads)\n", path,
                 (long long)KARIDNS_MAX_CONFIG_FILE_SIZE);
        return NULL;
    }
    char *buf = malloc(len + 1);
    if (!buf) {
        fclose(f);
        if (out_failed) *out_failed = true;
        dns_diag(DIAG_ERROR, DC_INTERNAL_OOM, path, 0, "Out of memory reading file: %s\n", path);
        return NULL;
    }
    size_t read_bytes = fread(buf, 1, len, f);
    buf[read_bytes] = '\0';
    fclose(f);
    /* review Z-2: the server refuses a file it cannot read whole or that holds a NUL byte (read_entire_file_stat()); the parsers stop at
     * the NUL, so the rest of the file was not checked and the check said OK */
    if (read_bytes != (size_t)len || kc_nul_byte(buf, read_bytes, path)) {
        if (read_bytes != (size_t)len) dns_diag(DIAG_ERROR, DC_IO_READ, path, 0, "Could not read file: %s (short read)\n", path);
        free(buf);
        if (out_failed) *out_failed = true;
        return NULL;
    }
    if (out_failed) *out_failed = false;
    return buf;
}

/* `karicheck zone <domain> -`: the zone text comes from standard input, at most 64 MiB (a bigger zone is refused, not cut).  The name the
 * messages and the JSON document give the "file". */
#define KC_STDIN_NAME "<stdin>"
#define KC_STDIN_MAX ((size_t)64 << 20)

/* T4-L4 (tools review 2026-11-23): the user the parsers run as when root runs karicheck.  -u user names it; without -u a zone file of the
 * standalone mode is parsed as `nobody`, and the commands that read the server's configuration (conf, zones, zone <domain> [config], db)
 * keep root: they read what karidns itself reads as root at its start, before its own drop (the configuration, its includes, the TSIG
 * key files and the zone files, which are often root's alone, mode 0600), and the parsers open those by path while they parse, so there is
 * no set of files to open first.  With -u they too run as that user, from the start (a file that user cannot read is then an error). */
static const char *g_kc_user;

/* The options of `zone` and `zones`, those of BIND's named-checkzone (docs/karicheck.md, ZONE CHECK OPTIONS): a severity is CHK_DEFAULT when the
 * option was not given */
typedef struct {
    uint8_t names, mx, mx_cname, ns, identical, srv_cname, spf, wildcard;      /* -k -m -M -n -r -S -T -W */
    enum { KI_NOT_GIVEN, KI_FULL, KI_FULL_SIBLING, KI_LOCAL, KI_LOCAL_SIBLING, KI_NONE } integrity;   /* -i */
    bool max_ttl_given;                                                       /* -l; 0: no limit */
    uint32_t max_ttl;
    bool quiet;                                                               /* -q */
    bool content_id;                                                          /* --content-id (zone) */
} kc_zone_opts_t;
#define KC_ZONE_OPTS_NONE { CHK_DEFAULT, CHK_DEFAULT, CHK_DEFAULT, CHK_DEFAULT, CHK_DEFAULT, CHK_DEFAULT, CHK_DEFAULT, CHK_DEFAULT, KI_NOT_GIVEN, false, 0, false, false }
static kc_zone_opts_t g_kc_zopt = KC_ZONE_OPTS_NONE;
KARIDNS_TOOL_FN const char *kc_pr(const char *s);

/* Drop root for good (setgroups, setgid, setuid, then a check that it held) to `user`; nothing when karicheck is not root or the user is
 * root.  0 = done (or nothing to do), -1 = refused or failed (reported; the caller stops: a check never goes on as root by accident). */
KARIDNS_TOOL_FN int kc_drop_privileges(const char *user) {
    if (geteuid() != 0 || strcmp(user, "root") == 0) return 0;
    struct passwd *pw = getpwnam(user);
    if (!pw) {
        dns_diag(DIAG_ERROR, DC_IO_PRIVILEGE_DROP, NULL, 0, "karicheck: the user '%s' to parse as does not exist (-u user)\n", kc_pr(user));
        return -1;
    }
    const uid_t uid = pw->pw_uid;
    const gid_t gid = pw->pw_gid;
    if (uid == 0 || gid == 0) {
        dns_diag(DIAG_ERROR, DC_IO_PRIVILEGE_DROP, NULL, 0, "karicheck: the user '%s' is root by another name (uid %u, gid %u); use -u root to keep root\n", kc_pr(user),
                 (unsigned)uid, (unsigned)gid);
        return -1;
    }
    /* (re-audit Info: errno is said only for the call that failed; a check of the ids after the calls has no errno of its own) */
    const char *step = setgroups(0, NULL) != 0 ? "setgroups" : setgid(gid) != 0 ? "setgid" : setuid(uid) != 0 ? "setuid" : NULL;
    if (step) {
        dns_diag(DIAG_ERROR, DC_IO_PRIVILEGE_DROP, NULL, 0, "karicheck: could not drop root to the user '%s': %s: %s\n", kc_pr(user), step, strerror(errno));
        return -1;
    }
    if (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid || setuid(0) == 0) {
        dns_diag(DIAG_ERROR, DC_IO_PRIVILEGE_DROP, NULL, 0, "karicheck: could not drop root to the user '%s': the ids are uid %u/%u gid %u/%u after the drop, or root could be taken back\n",
                 kc_pr(user), (unsigned)getuid(), (unsigned)geteuid(), (unsigned)getgid(), (unsigned)getegid());
        return -1;
    }
    return 0;
}

KARIDNS_TOOL_FN char *kc_read_stdin(bool *out_failed) {
    size_t len = 0, cap = 65536;
    char *buf = malloc(cap + 1);
    *out_failed = true;
    if (!buf) {
        dns_diag(DIAG_ERROR, DC_INTERNAL_OOM, KC_STDIN_NAME, 0, "Out of memory reading standard input\n");
        return NULL;
    }
    for (;;) {
        if (len == cap) {
            if (cap >= KC_STDIN_MAX) {                  /* full, and there may be more: one more byte decides */
                char probe;
                ssize_t more;
                while ((more = read(0, &probe, 1)) < 0 && errno == EINTR) {}
                if (more == 0) break;
                free(buf);
                dns_diag(DIAG_ERROR, DC_IO_STDIN_TOO_LARGE, KC_STDIN_NAME, 0,
                         "The zone text on standard input is larger than %zu bytes\n", (size_t)KC_STDIN_MAX);
                return NULL;
            }
            cap *= 2;
            char *nb = realloc(buf, cap + 1);
            if (!nb) {
                free(buf);
                dns_diag(DIAG_ERROR, DC_INTERNAL_OOM, KC_STDIN_NAME, 0, "Out of memory reading standard input\n");
                return NULL;
            }
            buf = nb;
        }
        ssize_t got = read(0, buf + len, cap - len);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) {
            int e = errno;
            free(buf);
            dns_diag(DIAG_ERROR, DC_IO_STDIN_READ, KC_STDIN_NAME, 0, "Could not read standard input: %s\n", strerror(e));
            return NULL;
        }
        if (got == 0) break;
        len += (size_t)got;
    }
    buf[len] = '\0';
    if (kc_nul_byte(buf, len, KC_STDIN_NAME)) {   /* review Z-2 */
        free(buf);
        return NULL;
    }
    *out_failed = false;
    return buf;
}

KARIDNS_TOOL_FN char *karicheck_load_file_cb(parse_context_t *ctx, const char *rel_path, dev_t *out_dev, ino_t *out_ino) {
    (void)ctx;
    /* 0.6.2 (audit M11): as the server reads it (no symbolic link as the last component, no FIFO, a size limit); the parser reports the
     * failure as "$INCLUDE file could not be read" */
    return zone_read_include_file(rel_path, ZONE_INCLUDE_MAX_BYTES, out_dev, out_ino);
}


// Print error context with caret
KARIDNS_TOOL_FN void print_error_context(const char *root_file_path, const char *root_buf, const parse_error_t *err, zone_arena_t *arena) {
    const char *file_path = root_file_path;
    const char *buf = root_buf;

    if (err->file_path) {
        bool found = false;
        for (int i = 0; i < arena->file_buf_count; i++) {
            if (arena->file_paths[i] && strcmp(arena->file_paths[i], err->file_path) == 0) {
                file_path = err->file_path;
                buf = arena->display_bufs[i];
                found = true;
                break;
            }
        }
        if (!found) {
            file_path = root_file_path;
            buf = root_buf;
        }
    }
    if (!buf) return;
    size_t offset = err->error_offset;
    size_t buf_len = strlen(buf);
    if (offset > buf_len) offset = buf_len;

    int line = 1;
    const char *line_start = buf;
    for (size_t i = 0; i < offset; i++) {
        if (buf[i] == '\n') {
            line++;
            line_start = buf + i + 1;
        }
    }

    const char *line_end = line_start;
    while (*line_end && *line_end != '\n' && *line_end != '\r') line_end++;

    const char *reason = err->error_message ? err->error_message : "the parser gave no reason (out of memory?)";
    /* a tinydns field the parser refuses for a reason a zone check has a code for (zone.tinydns.ipv6-hex, ...): that code, not zone.syntax */
    dns_diag_code_t code = err->diag_code > 0 && err->diag_code < DC__COUNT ? (dns_diag_code_t)err->diag_code : DC_ZONE_SYNTAX;
    if (strcmp(file_path, KC_STDIN_NAME) == 0 && strncmp(reason, "$INCLUDE is not available", 25) == 0) {
        code = DC_ZONE_INCLUDE_STDIN;                    /* a zone read from standard input has no directory to include from */
        reason = "$INCLUDE is refused in a zone read from standard input";
    }
    dns_diag(DIAG_ERROR, code, file_path, line, "Syntax error in %s at line %d\n", file_path, line);
    dns_diag_detail("Reason: %s\n\n", reason);

    // Limit line length to 80 chars
    size_t len = line_end - line_start;
    const char *print_start = line_start;
    int caret_pos = offset - (line_start - buf);
    bool clipped_start = false;
    bool clipped_end = false;

    if (len > 80) {
        if (caret_pos > 40) {
            print_start = line_start + caret_pos - 35;
            clipped_start = true;
        }
        if (line_end - print_start > 80) {
            len = 80;
            clipped_end = true;
        } else {
            len = line_end - print_start;
        }
        caret_pos = offset - (print_start - buf);
    }

    if (dns_diag_json_enabled()) return;      /* the document has the file, the line and the reason */
    fprintf(stderr, "%4d | ", line);
    if (clipped_start) fprintf(stderr, "... ");
    for (size_t i = 0; i < len; i++) {
        char c = print_start[i];
        if (c == '\r' || c == '\n' || c == '\0') break;
        fputc(c, stderr);
    }
    if (clipped_end) fprintf(stderr, " ...");
    fprintf(stderr, "\n");

    fprintf(stderr, "       ");
    if (clipped_start) fprintf(stderr, "    ");
    for (int i = 0; i < caret_pos; i++) fputc(' ', stderr);
    fprintf(stderr, "\033[1;31m^");
    for (size_t i = 1; i < err->token_length && i < 20; i++) fputc('~', stderr);
    fprintf(stderr, "\033[0m\n\n");
}

KARIDNS_TOOL_FN void normalize_domain_fqdn(const char *in, char *out, size_t out_cap) {
    size_t len = strlen(in);
    if (len > 0 && dns_name_len_no_root(in, len) == len && len + 1 < out_cap) {
        memcpy(out, in, len);
        out[len] = '.';
        out[len + 1] = '\0';
    } else {
        snprintf(out, out_cap, "%s", in);
    }
}

KARIDNS_TOOL_FN bool validate_cidr_syntax(const char *cidr) {
    if (!cidr) return false;
    char buf[128];
    strncpy(buf, cidr, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *slash = strchr(buf, '/');
    if (!slash) return false;
    *slash = '\0';
    const char *ip_part = buf;
    const char *prefix_part = slash + 1;
    if (*prefix_part == '\0') return false;
    char *endptr = NULL;
    long prefix = strtol(prefix_part, &endptr, 10);
    if (*endptr != '\0' || prefix < 0) return false;

    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, ip_part, &a4) == 1) {
        return prefix <= 32;
    } else if (inet_pton(AF_INET6, ip_part, &a6) == 1) {
        return prefix <= 128;
    }
    return false;
}

typedef struct { const char *zone; kc_tally_t *tally; } kc_out_of_zone_ud_t;

static void karicheck_report_out_of_zone(const dns_record_t *rec, void *ud) {
    const kc_out_of_zone_ud_t *u = ud;
    kc_warning(u->tally, DC_ZONE_OUT_OF_ZONE, "Zone '%s': out-of-zone record '%s' %s ignored (not at or below the zone apex; "
                         "the server does not load it)\n",
               u->zone, rec->name ? rec->name : "", rec->type ? rec->type : "");
}

/* parse_context_t.zone_exists: name が view (ud) のゾーンの頂点か */
/* program_zone_guard_check()'s lookup of a user (the account database of the host karicheck runs on) */
#define KC_ID_LOOKUP_BUF_MAX (1024 * 1024)
static bool kc_ident_lookup(const char *user, uid_t *uid, gid_t *gid, void *arg) {
    (void)arg;
    struct passwd pw, *res = NULL;
    char stackbuf[4096];
    char *buf = stackbuf;
    size_t len = sizeof(stackbuf);
    int rc;
    /* the same growing buffer as lookup_user_ids() (a long group list does not fit 4096 bytes: ERANGE is not "no such user") */
    while ((rc = getpwnam_r(user, &pw, buf, len, &res)) == ERANGE && len < KC_ID_LOOKUP_BUF_MAX) {
        if (buf != stackbuf) free(buf);
        len *= 2;
        buf = malloc(len);
        if (!buf) return false;
    }
    bool ok = rc == 0 && res;
    if (ok) {
        *uid = pw.pw_uid;
        *gid = pw.pw_gid;
    }
    if (buf != stackbuf) free(buf);
    return ok;
}

static bool kc_group_lookup(const char *group, gid_t *gid, void *arg) {
    (void)arg;
    struct group gr, *res = NULL;
    char stackbuf[4096];
    char *buf = stackbuf;
    size_t len = sizeof(stackbuf);
    int rc;
    while ((rc = getgrnam_r(group, &gr, buf, len, &res)) == ERANGE && len < KC_ID_LOOKUP_BUF_MAX) {
        if (buf != stackbuf) free(buf);
        len *= 2;
        buf = malloc(len);
        if (!buf) return false;
    }
    bool ok = rc == 0 && res;
    if (ok) *gid = gr.gr_gid;
    if (buf != stackbuf) free(buf);
    return ok;
}

/* The accounts every host has for its own daemons: a program-user that is one of them is shared with whatever else runs as it, and program-zone-mode guarded kills every
 * process of the program-user when the plugin stops (0.8 A2) */
static bool kc_shared_account(const char *user) {
    static const char *const names[] = { "nobody", "www", "www-data", "daemon", "operator", "bin", "sys", "man", "news", "uucp", "games", "mail", "smmsp", "mailnull", "proxy", NULL };
    for (int i = 0; names[i]; i++)
        if (strcmp(user, names[i]) == 0) return true;
    return false;
}

static bool kc_view_has_zone(const void *ud, const char *name) {
    return view_find_zone_config((const view_config_t *)ud, name) != NULL || view_find_in_view((const view_config_t *)ud, name) != NULL;
}

/* the addresses of a name from the resolver of the host, asked for as named-checkzone does (check-tool.c) */
KARIDNS_TOOL_FN void kc_getaddrs(const char *name, zone_lint_addrs_t *out) {
    struct addrinfo hints, *ai = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_flags = AI_CANONNAME;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    memset(out, 0, sizeof(*out));
    const int rc = getaddrinfo(name, NULL, &hints, &ai);      /* (the final dot of the name turns the search list off) */
    bool none = rc == EAI_NONAME;
#ifdef EAI_NODATA
    none = none || rc == EAI_NODATA;
#endif
    if (rc != 0) {
        out->status = none ? ZLA_NONE : ZLA_FAILED;
        snprintf(out->why, sizeof(out->why), "%s", gai_strerror(rc));
        return;
    }
    out->status = ZLA_FOUND;
    for (const struct addrinfo *p = ai; p; p = p->ai_next) {
        if (p->ai_canonname && !out->canon[0]) snprintf(out->canon, sizeof(out->canon), "%s", p->ai_canonname);
        if (p->ai_family != AF_INET && p->ai_family != AF_INET6) continue;
        if (out->n == ZONE_LINT_ADDRS_MAX) { out->more = true; break; }
        const bool v6 = p->ai_family == AF_INET6;
        out->addr[out->n].v6 = v6;
        if (v6) memcpy(out->addr[out->n].a, &((const struct sockaddr_in6 *)(const void *)p->ai_addr)->sin6_addr, 16);
        else memcpy(out->addr[out->n].a, &((const struct sockaddr_in *)(const void *)p->ai_addr)->sin_addr, 4);
        out->n++;
    }
    freeaddrinfo(ai);
}

/* What was asked for, and the answer: one question for a name in a run, however many NS, MX and SRV records of however many zones name it (one that
 * does not answer costs the time-out of the resolver) */
typedef struct { char *name; zone_lint_addrs_t ad; } kc_answer_t;
typedef struct {
    void (*ask)(const char *name, zone_lint_addrs_t *out);
    kc_answer_t **slot;         /* open addressing; cap is a power of two */
    size_t cap, n;
} kc_answers_t;
static kc_answers_t g_kc_answers = { kc_getaddrs, NULL, 0, 0 };

/* the slot of a name: its answer, or the empty one it goes to */
KARIDNS_TOOL_FN kc_answer_t **kc_answer_slot(kc_answer_t **slot, size_t cap, const char *name) {
    size_t s = dns_name_hash_ci(name) & (cap - 1);
    while (slot[s] && !domain_names_match_ci(slot[s]->name, name)) s = (s + 1) & (cap - 1);
    return &slot[s];
}

/* zone_lint_checkzone_t.lookup; ud: the kc_answers_t.  Without memory the answer is not kept. */
KARIDNS_TOOL_FN void kc_lookup(void *ud, const char *name, zone_lint_addrs_t *out) {
    kc_answers_t *c = ud;
    const kc_answer_t *known = c->cap ? *kc_answer_slot(c->slot, c->cap, name) : NULL;
    if (known) {
        *out = known->ad;
        return;
    }
    c->ask(name, out);
    if ((c->n + 1) * 2 > c->cap) {
        const size_t cap = c->cap ? c->cap * 2 : 64;
        kc_answer_t **slot = calloc(cap, sizeof(*slot));
        if (!slot) return;
        for (size_t k = 0; k < c->cap; k++)
            if (c->slot[k]) *kc_answer_slot(slot, cap, c->slot[k]->name) = c->slot[k];
        free(c->slot);
        c->slot = slot;
        c->cap = cap;
    }
    kc_answer_t *a = malloc(sizeof(*a));
    if (!a || !(a->name = strdup(name))) {
        free(a);
        return;
    }
    a->ad = *out;
    *kc_answer_slot(c->slot, c->cap, name) = a;
    c->n++;
}

/* The options of `zone` / `zones` over the check-* options of the configuration (`veff`), and the checks of named-checkzone they turn on (*cz): each
 * option its own, and all of them for a standalone zone file, whose defaults are those of named-checkzone (warn). */
KARIDNS_TOOL_FN void kc_apply_zone_opts(const kc_zone_opts_t *o, bool standalone, zone_veff_t *veff, zone_lint_checkzone_t *cz) {
    const uint8_t dflt = standalone ? CHK_WARN : CHK_DEFAULT, off = standalone ? CHK_WARN : CHK_IGNORE;
#define KC_SET(field, opt, d) do { if ((opt) != CHK_DEFAULT) (field) = (opt); else if ((d) != CHK_DEFAULT) (field) = (d); } while (0)
    KC_SET(veff->check_names, o->names, dflt);
    KC_SET(veff->chk[ZC_MX], o->mx, dflt);
    KC_SET(veff->chk[ZC_WILDCARD], o->wildcard, dflt);
    KC_SET(veff->chk[ZC_MX_CNAME], o->mx_cname, CHK_DEFAULT);
    KC_SET(veff->chk[ZC_SRV_CNAME], o->srv_cname, CHK_DEFAULT);
    KC_SET(cz->ns_address, o->ns, off);
    KC_SET(cz->identical, o->identical, off);
    KC_SET(cz->spf, o->spf, off);
#undef KC_SET
    const bool all = standalone || o->integrity != KI_NOT_GIVEN;
    cz->names = standalone || o->names != CHK_DEFAULT;
    cz->mx_address = standalone || o->mx != CHK_DEFAULT;
    cz->ns_targets = all;
    cz->mx_targets = all || o->mx != CHK_DEFAULT || o->mx_cname != CHK_DEFAULT;
    cz->srv_targets = all || o->srv_cname != CHK_DEFAULT;
    if (o->identical != CHK_DEFAULT) veff->chk[ZC_DUP_RECORDS] = CHK_IGNORE;      /* (-r takes the place of check-dup-records) */
    cz->ds = CHK_IGNORE;      /* (an error with -i only: a zone with a misplaced DS record passed before) */
    if (o->integrity != KI_NOT_GIVEN) {
        cz->no_integrity = o->integrity == KI_NONE;
        cz->no_sibling = o->integrity == KI_FULL_SIBLING || o->integrity == KI_LOCAL_SIBLING;
        cz->ds = CHK_FAIL;
        if (o->integrity == KI_FULL || o->integrity == KI_FULL_SIBLING) {
            cz->lookup = kc_lookup;
            cz->lookup_ud = &g_kc_answers;
        }
        veff->chk[ZC_INTEGRITY] = cz->no_integrity ? CHK_IGNORE : CHK_DEFAULT;
    }
}

/* --content-id: the id of the zone that check_zone_run() has checked, for the JSON document ("": none) */
static char g_kc_content_id[KRS_ID_TEXT_SIZE];

/* The content id (docs/krs1-spec.md) of the zone as the server would load it: of its data, and with a configuration (cfg) of its settings too.  The
 * image is made as reload_master_zone() makes it; a zone that the server does not load has no id. */
KARIDNS_TOOL_FN void kc_content_id(const zone_arena_t *arena, const char *domain, const zone_config_t *zcfg, const server_config_t *cfg, const view_config_t *view, kc_tally_t *tally) {
    char why_set[320] = "", settings[KARIDNS_SETTINGS_MAX + 1] = "";
    const char *why = NULL;
    uint8_t id[KRS_ID_LEN];
    krs_image_opts_t o = { .apex = domain, .settings = settings };
    if (cfg) {
        char text[KARIDNS_SETTINGS_MAX + 1];
        const char *const vname = view ? view->name : NULL;
        const size_t n = zone_settings_render_in_view(cfg, zcfg, vname, false, text, sizeof(text));
        if (!zone_settings_say_transfer(cfg, zcfg, vname))
            kc_warning(tally, DC_ZONE_CONTENT_ID_ACL, "Zone '%s': the settings that secondaries receive cannot say its allow-transfer (docs/karicheck.md, \"Content id\"): they let fewer clients in, or nobody, and "
                       "another list can have the same content id\n", domain);
        o.settings_len = n == (size_t)-1 ? n : zone_settings_canonical(text, n, NULL, 0, settings, sizeof(settings), why_set, sizeof(why_set));
        if (n == (size_t)-1) snprintf(why_set, sizeof(why_set), "its settings are longer than %u octets", KARIDNS_SETTINGS_MAX);
        const zone_ext_t *x = zext(zcfg);
        o.conf_tags[0] = x->location_tags ? x->location_tags : cfg->location_tags;
        o.conf_tag_count[0] = x->location_tags ? x->location_tag_count : cfg->location_tag_count;
        o.conf_tags[1] = x->ecs_tags ? x->ecs_tags : cfg->ecs_tags;
        o.conf_tag_count[1] = x->ecs_tags ? x->ecs_tag_count : cfg->ecs_tag_count;
    }
    if (o.settings_len == (size_t)-1 || zone_arena_check_soa_set(arena, domain, why_set, sizeof(why_set)) < 0) why = why_set;
    else if (!zone_arena_reference_soa(arena, domain)) why = "it has no SOA record";
    zone_image_t *img = why ? NULL : zone_image_freeze(arena, domain);
    if (!why && !img) why = "the server does not load it";
    if (!why && krs_image_id(img, &o, id, NULL, &why) == KRS_OK) why = NULL;
    zone_image_free(img);
    if (why) {
        kc_error(tally, DC_ZONE_CONTENT_ID, "Zone '%s' has no content id: %s\n", domain, why);
        return;
    }
    krs_id_text(id, g_kc_content_id);
    int views = 0;                                    /* that have a zone of this name: the line says which one this is */
    for (const view_config_t *v = cfg ? cfg->views : NULL; v; v = v->next)
        for (const zone_config_t *z = v->zones; z; z = z->next)
            if (strcasecmp(z->domain, domain) == 0) views++;
    if (views > 1) dns_diag_plain(stdout, "[CONTENT-ID] %s %s (zone data and settings, view '%s')\n", g_kc_content_id, domain, view ? view->name : "");
    else dns_diag_plain(stdout, "[CONTENT-ID] %s %s (%s)\n", g_kc_content_id, domain, cfg ? "zone data and settings" : "zone data");
}

KARIDNS_TOOL_FN int check_zone_run(const char *domain_raw, const char *file_arg, bool is_standalone, bool is_catalog, const char *file_format, const zone_config_t *zcfg, const server_config_t *cfg, const view_config_t *view) {
    // Normalize domain to FQDN: append trailing dot if missing.
    // Without this, "example.com" wouldn't match records expanded to "example.com."
    char domain_buf[256];
    normalize_domain_fqdn(domain_raw, domain_buf, sizeof(domain_buf));
    const char *domain = domain_buf;
    kc_tally_t tally = {0};

    /* D-24: karidns は相対パス ("../" を含むものも) を起動時のディレクトリから、絶対パスはそのまま
     * 開くので、standalone モードでも絶対パスや "../" を警告しない */

    /* `-` as the zone file of the standalone mode: the zone text comes from standard input (D-4) */
    bool from_stdin = is_standalone && strcmp(file_arg, "-") == 0;
    const char *file_path = from_stdin ? KC_STDIN_NAME : file_arg;
    bool failed = false;
    char *buf = from_stdin ? kc_read_stdin(&failed) : read_file_or_die(file_path, &failed);
    if (failed || !buf) return 1;

    char *mutable_buf = strdup(buf);
    if (!mutable_buf) {
        free(buf);
        kc_error(&tally, DC_INTERNAL_OOM, "Out of memory\n");
        return 1;
    }

    zone_arena_t arena;
    zone_arena_init(&arena);

    char *root_path_copy = strdup(file_path);
    if (!root_path_copy || zone_arena_add_file(&arena, mutable_buf, (char*)buf, root_path_copy) != 0) {
        free(root_path_copy);
        free(mutable_buf);
        free(buf);
        kc_error(&tally, DC_INTERNAL_OOM, "Out of memory\n");
        return 1;
    }

    parse_error_t err = {0};
    char *root_ttl = NULL;
    char *root_ecs_tag = NULL;
    char *root_loc_tag = NULL;
    char *visited_paths[16];
    dev_t visited_devs[16];
    ino_t visited_inos[16];
    char *root_path = realpath(file_path, NULL);
    if (!root_path) root_path = strdup(file_path);

    char *base_dir = get_base_dir(file_path);
    if (!base_dir) {
        kc_error(&tally, DC_INTERNAL_OOM, "Out of memory allocating base_dir\n");
        free(root_path);
        zone_arena_destroy(&arena);
        return 1;
    }
    /* The server decides which $INCLUDE files are allowed on absolute paths (the directory of the zone file and options { directory });
     * karicheck makes both absolute the same way (from the current directory, as karidns does from its startup directory), so that
     * the verdicts and messages are the same. */
    char cwd_buf[PATH_MAX], dir_abs[PATH_MAX];
    cwd_buf[0] = '\0';
    if (!getcwd(cwd_buf, sizeof(cwd_buf))) cwd_buf[0] = '\0';
    if (base_dir[0] != '/' && cwd_buf[0]) {
        size_t n = strlen(cwd_buf) + 1 + strlen(base_dir) + 1;
        char *abs_base = malloc(n);
        if (abs_base) {
            snprintf(abs_base, n, "%s/%s", cwd_buf, base_dir);
            free(base_dir);
            base_dir = abs_base;
        }
    }
    const char *directory = NULL;
    if (cfg && cfg->directory) {
        if (cfg->directory[0] == '/' || !cwd_buf[0]) snprintf(dir_abs, sizeof(dir_abs), "%s", cfg->directory);
        else snprintf(dir_abs, sizeof(dir_abs), "%s/%s", cwd_buf, cfg->directory);
        directory = dir_abs;
    }

    dev_t root_dev = 0;
    ino_t root_ino = 0;
    struct stat root_st;
    memset(&root_st, 0, sizeof(root_st));
    if (from_stdin || stat(file_path, &root_st) == 0) {
        root_dev = root_st.st_dev;
        root_ino = root_st.st_ino;
    } else {
        dns_diag(DIAG_ERROR | DIAG_UNTAGGED, DC_IO_STAT, file_path, 0, "Failed to stat root zone file: %s\n", file_path);
        free((void*)base_dir);
        free(root_path);
        zone_arena_destroy(&arena);
        return 1;
    }
    /* T4-L4: a zone file of the standalone mode is often one from elsewhere.  The file (or standard input) is read and examined above with
     * the rights of whoever runs karicheck; when that is root, the parsers run as `nobody` (or the -u user): an $INCLUDE is then opened with
     * that user's rights, and a parser fault has no root to give away.  `-u root` keeps root (an $INCLUDE only root may read). */
    if (is_standalone && kc_drop_privileges(g_kc_user ? g_kc_user : "nobody") != 0) {
        free((void*)base_dir);
        free(root_path);
        zone_arena_destroy(&arena);
        return 1;
    }

    parse_context_t ctx = {
        .base_dir = base_dir,
        .directory = directory,
        .default_origin = domain,
        .is_standalone_mode = is_standalone,
        .err_out = &err,
        .current_depth = 0,
        .visited_paths = visited_paths,
        .visited_devs = visited_devs,
        .visited_inos = visited_inos,
        .visited_count = 1,
        .visited_cap = 16,
        .load_file_cb = from_stdin ? NULL : karicheck_load_file_cb,       /* stdin: no $INCLUDE (the parser says so) */
        .shared_ttl_io = &root_ttl,
        .shared_ecs_tag_io = &root_ecs_tag,
        .shared_loc_tag_io = &root_loc_tag
    };
    ctx.visited_paths[0] = root_path;
    ctx.visited_devs[0] = root_dev;
    ctx.visited_inos[0] = root_ino;
    ctx.source_mtime = root_st.st_mtime; /* tinydns の SOA serial (サーバーと同じくファイルの mtime) */

    /* サーバー (reload_master_zone) と同じく、tinydns の親子ゾーンの振り分けには
     * このゾーンと同じ view のゾーン (O-11: view の全ゾーン) を、view の索引で引く */
    if (view) {
        ctx.zone_exists = kc_view_has_zone;
        ctx.zone_exists_ud = view;
    }

    {   /* review Z-1: a $GENERATE over max-records fails while parsing, as in the server */
        zone_limits_t lim0;
        zone_limits_effective(cfg, zcfg, view ? view->name : NULL, &lim0);
        ctx.max_records = (size_t)lim0.max_records;
        /* check-svcb no: the zone parser leaves BIND's SVCB rules out, as the server does (reload_master_zone()) */
        zone_veff_t veff0;
        zone_vopts_effective(cfg, zcfg, view ? view->name : NULL, &veff0);
        ctx.no_check_svcb = veff0.chk[ZC_SVCB] == CHK_IGNORE;
    }
    int res;
    if (file_format && strcasecmp(file_format, "tinydns") == 0) {
        res = parse_tinydns_data(mutable_buf, strlen(mutable_buf), &arena, &ctx);
    } else {
        res = parse_zone_fast(mutable_buf, strlen(mutable_buf), &arena, &ctx);
    }
    ctx.zone_exists = NULL;
    if (res < 0) {
        print_error_context(file_path, buf, &err, &arena);
        free((void*)ctx.base_dir);
        zone_arena_destroy(&arena);
        free(root_path);
        return 1;
    }

    /* R-27: サーバーと同じく、ゾーン外のデータは警告して読み込まない (RFC 1034 §4.2) */
    kc_out_of_zone_ud_t ooz = {domain, &tally};
    zone_arena_drop_out_of_zone(&arena, domain, karicheck_report_out_of_zone, &ooz);
    if (ctx.out_of_zone_count > 0) {
        kc_warning(&tally, DC_ZONE_TINYDNS_OUT_OF_ZONE, "Zone '%s': %zu tinydns record(s) belong to no zone configured in the same "
                        "view and are ignored (first: '%s')\n",
                domain, ctx.out_of_zone_count, ctx.first_out_of_zone ? ctx.first_out_of_zone : "");
    }

    if (arena.count == 0) {
        kc_error(&tally, DC_ZONE_EMPTY, "No records found in zone '%s' (%s)\n", domain, file_path);
        free((void*)ctx.base_dir);
        zone_arena_destroy(&arena);
        free(root_path);
        return 1;
    }

    zone_lint_ttl(&arena, "zone file", &tally);
    if (ctx.no_ttl_count > 0 && !(file_format && strcasecmp(file_format, "tinydns") == 0)) {
        kc_warning(&tally, DC_ZONE_TTL_MISSING, "Zone '%s': %s:%zu: no TTL specified for '%s' (no $TTL, no earlier TTL, no SOA to take one from); %zu record(s) are "
                        "served with 3600; BIND rejects such a zone (\"no TTL specified\"). Add a $TTL line\n",
                domain, ctx.first_no_ttl_file ? ctx.first_no_ttl_file : file_path, ctx.first_no_ttl_line,
                ctx.first_no_ttl_owner ? ctx.first_no_ttl_owner : "", ctx.no_ttl_count);
    }
    if (ctx.long_txt_count > 0 && !(file_format && strcasecmp(file_format, "tinydns") == 0)) {
        kc_warning(&tally, DC_ZONE_STRING_LONG, "Zone '%s': %s:%zu: a character-string of more than 255 octets in '%s' (%zu record(s) in all); BIND rejects this. It is served as 255-octet strings\n",
                domain, ctx.first_long_txt_file ? ctx.first_long_txt_file : file_path, ctx.first_long_txt_line,
                ctx.first_long_txt_owner ? ctx.first_long_txt_owner : "", ctx.long_txt_count);
    }

    if (g_kc_zopt.max_ttl_given && g_kc_zopt.max_ttl > 0) {      /* -l: the TTLs as the file has them, before those of an RRset are made equal */
        const long k = zone_lint_max_ttl(&arena, g_kc_zopt.max_ttl);
        if (k != -1) {
            if (k < 0) kc_error(&tally, DC_INTERNAL_OOM, "out of memory while checking the TTLs of zone '%s'\n", domain);
            else kc_error(&tally, DC_ZONE_LIMITS, "Zone '%s': '%s' %s has TTL %u, which exceeds the maximum TTL %u (-l)\n", domain, arena.records[k].name,
                          arena.records[k].type ? arena.records[k].type : "", arena.records[k].ttl_value, g_kc_zopt.max_ttl);
            free((void*)ctx.base_dir);
            zone_arena_destroy(&arena);
            free(root_path);
            return 1;
        }
    }

    if (build_zone_index(&arena, true) != 0) {
        kc_error(&tally, DC_INTERNAL_OOM, "Memory allocation failed during index build for '%s'\n", domain);
        free((void*)ctx.base_dir);
        zone_arena_destroy(&arena);
        free(root_path);
        return 1;
    }
    if (validate_zone_dname(&arena, &err) < 0) {
        print_error_context(file_path, buf, &err, &arena);
        free((void*)ctx.base_dir);
        zone_arena_destroy(&arena);
        free(root_path);
        return 1;
    }
    if (validate_zone_name_lengths(&arena, &err) < 0) {
        print_error_context(file_path, buf, &err, &arena);
        free((void*)ctx.base_dir);
        zone_arena_destroy(&arena);
        free(root_path);
        return 1;
    }
    /* batch 7: the check-* severities and the size limits (max-records, max-records-per-type, max-types-per-name, max-zone-ttl) that apply to the zone;
     * the server refuses a zone that breaks a limit (reload_master_zone()), so this is an error here too */
    zone_veff_t veff;
    zone_vopts_effective(cfg, zcfg, view ? view->name : NULL, &veff);
    {
        zone_limits_t lim;
        zone_limits_effective(cfg, zcfg, view ? view->name : NULL, &lim);
        if (g_kc_zopt.max_ttl_given) lim.max_zone_ttl = 0;      /* (-l takes the place of max-zone-ttl) */
        char lim_err[320];
        if (zone_arena_check_limits(&arena, &lim, lim_err, sizeof(lim_err)) < 0) {
            kc_error(&tally, DC_ZONE_LIMITS, "Zone '%s': %s (the server does not load this zone)\n", domain, lim_err);
            free((void*)ctx.base_dir);
            zone_arena_destroy(&arena);
            free(root_path);
            return 1;
        }
    }
    {   /* B9a (design 3.6b): PowerDNS ALIAS / LUA records.  The same rules the server applies when it publishes the zone. */
        char pdns_why[400];
        if (validate_zone_pdns_types(&arena, &err, pdns_why, sizeof(pdns_why)) < 0) {
            kc_error(&tally, DC_ZONE_PDNS_TYPES, "Zone '%s': %s (the server does not load this zone)\n", domain, pdns_why);
            free((void*)ctx.base_dir);
            zone_arena_destroy(&arena);
            free(root_path);
            return 1;
        }
    }

    dns_diag_plain(stdout, "[OK] Zone '%s' parsed successfully (%zu records)\n", domain, arena.count);
    zone_lint_pdns_types(&arena, domain, &tally);
    {
        /* the library of zone checks (dns_zone_lint.c) is shared with karidns-dbloader --check, which runs it on database zones */
        zone_lint_checkzone_t cz = {0};
        kc_apply_zone_opts(&g_kc_zopt, is_standalone, &veff, &cz);
        zone_lint_in_t lin = {0};
        lin.domain = domain;
        lin.src = file_path;
        lin.raw_text = buf;
        lin.is_catalog = is_catalog;
        lin.ecs_tags = (zcfg && zext(zcfg)->ecs_tags) ? zext(zcfg)->ecs_tags : (cfg ? cfg->ecs_tags : NULL);
        lin.ecs_tag_count = (zcfg && zext(zcfg)->ecs_tags) ? zext(zcfg)->ecs_tag_count : (cfg ? cfg->ecs_tag_count : 0);
        lin.loc_tags = (zcfg && zext(zcfg)->location_tags) ? zext(zcfg)->location_tags : (cfg ? cfg->location_tags : NULL);
        lin.loc_tag_count = (zcfg && zext(zcfg)->location_tags) ? zext(zcfg)->location_tag_count : (cfg ? cfg->location_tag_count : 0);
        lin.chk = veff.chk;
        lin.chk_names = veff.check_names;
        lin.cz = &cz;
        zone_lint_records(&arena, &lin, &tally);
    }
    if (g_kc_zopt.content_id) kc_content_id(&arena, domain, zcfg, cfg, view, &tally);

    dns_diag_plain(stdout, "[RESULT] Zone '%s': %d error(s), %d warning(s)\n", domain, tally.errors, tally.warnings);
    free((void*)ctx.base_dir);
    zone_arena_destroy(&arena); // frees mutable_buf via arena.file_bufs[0]; do not free() it again here
    free(root_path);
    if (tally.errors > 0) {
        dns_diag_plain(stderr, "[FAIL] Zone '%s' contains invalid records.\n", domain);
        return 1;
    }
    dns_diag_plain(stdout, "[OK] Zone '%s' is valid.\n", domain);
    return 0;
}

/* One zone: check_zone_run() with the context JSON mode needs (what the messages are about) and the zones[] entry that sums them up.
 * The file `-` of the standalone mode is standard input. */
KARIDNS_TOOL_FN int check_zone(const char *domain_raw, const char *file_path, bool is_standalone, bool is_catalog, const char *file_format, const zone_config_t *zcfg, const server_config_t *cfg, const view_config_t *view) {
    char domain[256];
    normalize_domain_fqdn(domain_raw, domain, sizeof(domain));
    const char *shown = is_standalone && strcmp(file_path, "-") == 0 ? KC_STDIN_NAME : file_path;
    const char *vname = view ? view->name : NULL;
    dns_diag_set_zone(domain, vname);
    dns_diag_set_file(shown);
    dns_diag_mark_t mark = dns_diag_mark();
    g_kc_content_id[0] = '\0';
    int rc = check_zone_run(domain_raw, file_path, is_standalone, is_catalog, file_format, zcfg, cfg, view);
    dns_diag_zone_result(domain, vname, shown, file_format && strcasecmp(file_format, "tinydns") == 0 ? "tinydns" : "bind", mark);
    if (g_kc_content_id[0]) dns_diag_zone_content_id(g_kc_content_id, cfg != NULL);
    dns_diag_set_zone(NULL, NULL);
    dns_diag_set_file(NULL);
    return rc;
}

KARIDNS_TOOL_FN bool kc_db_identity(const database_config_t *db, uid_t *uid, gid_t *gid, bool *drop, char *who, size_t whocap);

extern char **environ;

/* Start the loader at `lp` with `argv` (P1, P5, S-5; `karicheck conf` for --drivers and `karicheck db` for --check share it).
 * The child: stdin from /dev/null, stdout on out_fd, stderr on out_fd too or on /dev/null, every other descriptor closed
 * (closefrom(3)), the loader file opened for execution and checked as the open file with the rights of the user who runs
 * karicheck (exec_file_open_checked(): what karidns checks), then the drop to loader-user / loader-group when root runs
 * karicheck (the loader is never run as root), an empty environment, cwd "/", and the checked file is executed
 * (exec_file_exec_fd()).  Returns the pid, or -1. */
KARIDNS_TOOL_FN pid_t kc_loader_spawn(const char *lp, const char *const *argv, bool drop, uid_t uid, gid_t gid, int out_fd,
                                      bool err_to_out) {
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid != 0) return pid;
    char msg[400];
    int dn = open("/dev/null", O_RDWR);
    if (dn >= 0) dup2(dn, 0);
    dup2(out_fd, 1);
    if (err_to_out) dup2(out_fd, 2);
    else if (dn >= 0) dup2(dn, 2);
#if defined(__FreeBSD__)
    closefrom(3);                                       /* S-5: every descriptor, not only 3..255 */
#else
    for (int fd = 3; fd < 4096; fd++) close(fd);        /* a portable build of karicheck (no closefrom() on macOS) */
#endif
    signal(SIGPIPE, SIG_DFL);
    char err[400];
    int xfd = exec_file_open_checked(lp, geteuid(), "database loader", "this user", err, sizeof(err));
    if (xfd < 0) {
        int n = snprintf(msg, sizeof(msg), "%s\n", err);
        (void)!write(2, msg, snprintf_len(n, sizeof(msg)));
        _exit(126);
    }
    if (drop) {
        const char *step = setgroups(0, NULL) != 0 ? "setgroups" : setgid(gid) != 0 ? "setgid" : setuid(uid) != 0 ? "setuid" : NULL;
        if (step || getuid() != uid || geteuid() != uid) {
            int n = step ? snprintf(msg, sizeof(msg), "cannot drop to the loader user: %s: %s\n", step, strerror(errno))
                         : snprintf(msg, sizeof(msg), "cannot drop to the loader user: the uid is %u/%u after the drop\n", (unsigned)getuid(), (unsigned)geteuid());
            (void)!write(2, msg, snprintf_len(n, sizeof(msg)));
            _exit(126);
        }
    }
    static char *empty_env[] = { NULL };
    environ = empty_env;
    if (chdir("/") != 0) _exit(126);
    exec_file_exec_fd(xfd, lp, (char *const *)argv, empty_env);
    int n = snprintf(msg, sizeof(msg), "cannot execute '%s': %s\n", lp, strerror(errno));
    (void)!write(2, msg, snprintf_len(n, sizeof(msg)));
    _exit(127);
}

/* The drivers the loader at `path` was built with (`karidns-dbloader --drivers`, one name per line), run without a
 * shell and with the loader's rights (kc_loader_spawn()).  false: it could not be run or did not succeed. */
KARIDNS_TOOL_FN bool kc_loader_drivers(const database_config_t *db, const char *path, char *out, size_t cap) {
    int fds[2];
    out[0] = '\0';
    uid_t uid = 0;
    gid_t gid = 0;
    bool drop = false;
    char who[400];
    if (!kc_db_identity(db, &uid, &gid, &drop, who, sizeof(who))) return false;   /* root without loader-user: said on stderr */
    if (pipe(fds) != 0) return false;
    static const char *const argv[] = { "karidns-dbloader", "--drivers", NULL };
    pid_t pid = kc_loader_spawn(path, argv, drop, uid, gid, fds[1], false);
    close(fds[1]);
    if (pid < 0) {
        close(fds[0]);
        return false;
    }
    size_t n = 0;
    ssize_t r;
    while ((r = read(fds[0], out + n, cap - 1 - n)) > 0 && (n += (size_t)r) < cap - 1) {}
    out[n] = '\0';
    close(fds[0]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

/* is `name` one of the lines of `list`? */
KARIDNS_TOOL_FN bool kc_line_listed(const char *list, const char *name) {
    size_t nl = strlen(name);
    for (const char *p = list; *p;) {
        const char *e = strchr(p, '\n');
        size_t l = e ? (size_t)(e - p) : strlen(p);
        if (l == nl && strncmp(p, name, nl) == 0) return true;
        p += l + (e ? 1 : 0);
    }
    return false;
}

/* The loader file the way db_sup_init() (dns_db_supervisor.c, check_loader_path) wants it: a regular file that the user running karidns may
 * execute, owned by root or by that user, not writable by group or others.  Here the user who runs karicheck stands in for the one who
 * runs karidns (as root the file must be root's).  Reports errors (karicheck conf and karicheck db); true when the file can be executed. */
KARIDNS_TOOL_FN bool kc_check_loader_file(kc_tally_t *t, const char *lp) {
    /* P1 / P5: the same open-and-check as karidns (exec_file_open_checked()); any violation is an error and false, so the
     * loader is not run (before B12's fix an owner or mode error still returned true and root ran the file) */
    char err[600];
    int fd = exec_file_open_checked(lp, geteuid(), "database loader", "this user", err, sizeof(err));
    if (fd < 0) {
        kc_error(t, DC_CONF_DATABASE_LOADER_FILE, "%s; karidns refuses to run it\n", err);
        return false;
    }
    close(fd);
    return true;
}

/* has the loader at `lp` been built with the driver `driver`?  (karicheck conf and karicheck db; run with the loader's rights) */
KARIDNS_TOOL_FN void kc_check_loader_driver(kc_tally_t *t, const database_config_t *db, const char *lp, const char *driver) {
    char drivers[256];
    if (!kc_loader_drivers(db, lp, drivers, sizeof(drivers)))
        kc_error(t, DC_CONF_DATABASE_LOADER_ANSWER, "database loader '%s' did not answer --drivers; is it karidns-dbloader?\n", lp);
    else if (!kc_line_listed(drivers, driver)) {
        for (char *c = drivers; *c; c++)
            if (*c == '\n') *c = (c[1] ? ',' : '\0');
        kc_error(t, DC_CONF_DATABASE_DRIVER, "driver %s is not available in this installation (the loader '%s' has: %s)\n", driver, lp,
                 drivers[0] ? drivers : "no driver");
    }
}

/* the value of keyword `key` in a libpq keyword/value connection string (the last one wins, as in libpq): "keyword = value", blanks around
 * the '=' are allowed, a value is bare (ends at a blank, a backslash escapes the next character) or 'single quoted' (backslash escapes) */
KARIDNS_TOOL_FN bool kc_conninfo_kw(const char *s, const char *key, char *out, size_t cap) {
    bool found = false;
    size_t klen = strlen(key);
    while (*s) {
        while (isspace((unsigned char)*s)) s++;
        const char *kw = s;
        while (*s && *s != '=' && !isspace((unsigned char)*s)) s++;
        size_t kn = (size_t)(s - kw);
        while (isspace((unsigned char)*s)) s++;
        if (*s != '=') break;                                   /* not "keyword = value": the rest is not a connection string */
        s++;
        while (isspace((unsigned char)*s)) s++;
        char val[256];
        size_t vn = 0;
        if (*s == '\'') {
            s++;
            while (*s && *s != '\'') {
                if (*s == '\\' && s[1]) s++;
                if (vn + 1 < sizeof(val)) val[vn++] = *s;
                s++;
            }
            if (*s == '\'') s++;
        } else {
            while (*s && !isspace((unsigned char)*s)) {
                if (*s == '\\' && s[1]) s++;
                if (vn + 1 < sizeof(val)) val[vn++] = *s;
                s++;
            }
        }
        val[vn] = '\0';
        if (kn == klen && strncmp(kw, key, klen) == 0) {
            snprintf(out, cap, "%s", val);
            found = true;
        }
    }
    return found;
}

/* the value of `key` among the "?a=b&c=d" parameters of a postgresql:// URI */
KARIDNS_TOOL_FN bool kc_conninfo_uri_param(const char *s, const char *key, char *out, size_t cap) {
    bool found = false;
    size_t klen = strlen(key);
    for (const char *q = strchr(s, '?'); q; q = strchr(q, '&')) {
        q++;
        if (strncmp(q, key, klen) == 0 && q[klen] == '=') {
            size_t n = strcspn(q + klen + 1, "& ");
            if (n >= cap) n = cap - 1;
            memcpy(out, q + klen + 1, n);
            out[n] = '\0';
            found = true;
        }
    }
    return found;
}

KARIDNS_TOOL_FN bool kc_conninfo_is_uri(const char *s) {
    return strncmp(s, "postgresql://", 13) == 0 || strncmp(s, "postgres://", 11) == 0;
}

/* B10: does a libpq connection string reach the server over a UNIX socket?  A host that starts with '/' (%2F in a URI) does, and so
 * does a string without any host (libpq's default); a host name or address (keyword form or URI authority) does not.  hostaddr
 * without host is a TCP connection. */
KARIDNS_TOOL_FN bool kc_conninfo_unix_socket(const char *s) {
    char hbuf[256], tmp[8];
    const char *hv = NULL;
    bool hostaddr = false;
    if (kc_conninfo_is_uri(s)) {
        const char *a = strstr(s, "//") + 2;
        const char *e = a + strcspn(a, "/? ");
        const char *at = memchr(a, '@', (size_t)(e - a));
        if (at) a = at + 1;
        if (a < e) hv = a;                                          /* the host of the authority */
        if (kc_conninfo_uri_param(s, "host", hbuf, sizeof(hbuf))) hv = hbuf;
        hostaddr = kc_conninfo_uri_param(s, "hostaddr", tmp, sizeof(tmp));
    } else {
        if (kc_conninfo_kw(s, "host", hbuf, sizeof(hbuf))) hv = hbuf;
        hostaddr = kc_conninfo_kw(s, "hostaddr", tmp, sizeof(tmp));
    }
    if (hv) return *hv == '/' || strncasecmp(hv, "%2f", 3) == 0;
    return !hostaddr;
}

/* sslmode=verify-full in a libpq connection string (keyword form with blanks around the '=' and quotes, or a URI parameter) */
KARIDNS_TOOL_FN bool kc_conninfo_verify_full(const char *s) {
    char v[64];
    bool got = kc_conninfo_is_uri(s) ? kc_conninfo_uri_param(s, "sslmode", v, sizeof(v)) : kc_conninfo_kw(s, "sslmode", v, sizeof(v));
    return got && strcmp(v, "verify-full") == 0;
}

/* An SQLite3 database file: it must exist, be in WAL mode (bytes 18 and 19 of the header are 2: file format
 * write / read version, https://www.sqlite.org/fileformat2.html), not be readable by others, and not sit in a
 * directory others can write to. */
KARIDNS_TOOL_FN void kc_check_sqlite_file(kc_tally_t *t, const char *what, const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) {
        kc_error(t, DC_CONF_DATABASE_FILE, "%s: database file '%s': %s\n", what, path, strerror(errno));
        return;
    }
    if (!S_ISREG(st.st_mode)) {
        kc_error(t, DC_CONF_DATABASE_FILE_TYPE, "%s: database file '%s' is not a regular file\n", what, path);
        return;
    }
    if (st.st_mode & S_IROTH)
        kc_warning(t, DC_CONF_DATABASE_FILE_READABLE, "%s: database file '%s' is readable by everyone (mode %04o); the zone data should be private\n",
                   what, path, (unsigned)(st.st_mode & 07777));
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash) *(slash == dir ? slash + 1 : slash) = '\0';
    else snprintf(dir, sizeof(dir), ".");
    struct stat ds;
    if (stat(dir, &ds) == 0 && (ds.st_mode & S_IWOTH) && !(ds.st_mode & S_ISVTX))
        kc_warning(t, DC_CONF_DATABASE_DIR_WRITABLE, "%s: the directory '%s' of the database file is writable by everyone\n", what, dir);
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        kc_warning(t, DC_CONF_DATABASE_FILE_UNREADABLE, "%s: cannot read '%s' to check its journal mode: %s (run karicheck as the loader user to check it)\n",
                   what, path, strerror(errno));
        return;
    }
    unsigned char h[100];
    ssize_t n = read(fd, h, sizeof(h));
    close(fd);
    if (n < 20 || memcmp(h, "SQLite format 3\0", 16) != 0) {
        if (n == 0)
            kc_error(t, DC_CONF_DATABASE_FILE_EMPTY, "%s: database file '%s' is empty; create the PowerDNS schema first\n", what, path);
        else
            kc_error(t, DC_CONF_DATABASE_FILE_FORMAT, "%s: '%s' is not an SQLite3 database\n", what, path);
        return;
    }
    if (h[18] != 2 || h[19] != 2)
        kc_error(t, DC_CONF_DATABASE_WAL, "%s: database file '%s' is not in WAL mode (run: sqlite3 '%s' 'PRAGMA journal_mode=WAL;')\n", what,
                 path, path);
}

KARIDNS_TOOL_FN bool kc_db_uses_store(const server_config_t *cfg);

/* beta design 7.2: the checks of options { database { } } that need no connection.  `karicheck db` (B12) reads the
 * data.  Returns the number of errors. */
KARIDNS_TOOL_FN int kc_check_database(const server_config_t *cfg) {
    const database_config_t *db = &cfg->database;
    if (!db->enabled) return 0;
    kc_tally_t t = {0};
    bool sqlite = db->driver && strcmp(db->driver, "sqlite3") == 0;

    /* loader-user / loader-group (P4: root by another name, uid 0 or the root group, is refused as karidns refuses it) */
    uid_t loader_uid = (uid_t)-1;
    bool have_uid = false;
    char id_err[256];
    bool id_root = identity_names_root(db->loader_user, db->loader_group, id_err, sizeof(id_err));
    if (db->loader_user) {
        struct passwd *pw = getpwnam(db->loader_user);
        if (!pw) kc_error(&t, DC_CONF_DATABASE_LOADER_USER, "database loader-user '%s' does not exist\n", db->loader_user);
        else if (!id_root) { loader_uid = pw->pw_uid; have_uid = true; }
    } else {
        kc_warning(&t, DC_CONF_DATABASE_LOADER_USER_MISSING, "database: no loader-user; karidns refuses to start as root without one\n");
    }
    if (db->loader_group && !getgrnam(db->loader_group))
        kc_error(&t, DC_CONF_DATABASE_LOADER_GROUP, "database loader-group '%s' does not exist\n", db->loader_group);
    if (id_root) kc_error(&t, DC_CONF_DATABASE_IDENTITY_ROOT, "database loader-user / loader-group: %s; karidns refuses to start\n", id_err);

    /* loader-path: owned by root (or by the user running karidns), not group / world writable, executable; and it has the driver.
     * Run by root, --drivers is run as loader-user (kc_loader_spawn()); without a loader-user root cannot run it at all. */
    const char *lp = db_loader_path(cfg);
    bool loader_ok = kc_check_loader_file(&t, lp);
    if (loader_ok && db->driver) {
        if (geteuid() == 0 && !have_uid)
            kc_warning(&t, DC_CONF_DATABASE_DRIVERS_NOT_RUN, "database loader '%s': --drivers was not run: karicheck is run by root and the loader is only run as loader-user\n", lp);
        else
            kc_check_loader_driver(&t, db, lp, db->driver);
    }

    /* D1a step 7 (design 8.4): the hot list is made from the frequencies the cache manager keeps, which it does only with memory-limit
     * (0.7.x: an unset memory-limit is the default from the RAM when the zones go to the store; `memory-limit unlimited`, or no memory-limit without the store, is none) */
    const bool no_limit = db->memory_limit == 0 && !db->memory_limit_auto && !db->memory_limit_pct && (db->memory_limit_unlimited || !kc_db_uses_store(cfg));
    const char *why = db->memory_limit_unlimited ? "memory-limit unlimited" : "no memory-limit and no zone store";
    /* 0.7.x: memory-limit <N>% of the RAM of this host (the one the server is assumed to run on) below the least the server uses: raised to it */
    if (db->memory_limit_pct) {
        const uint64_t ram = ma_host_ram();
        ma_limit_t ml;
        ma_limit_resolve(0, false, false, db->memory_limit_pct, kc_db_uses_store(cfg), ram, &ml);
        if (ml.raised) {
            char d[400];
            ma_text_limit(d, sizeof(d), &ml, ram);
            kc_warning(&t, DC_CONF_DATABASE_MEMORY_PCT, "database: %s (the RAM of this host)\n", d);
        }
    }
    if (db->loader_state_file && no_limit)
        kc_warning(&t, DC_CONF_DATABASE_STATE_FILE, "database: loader-state-file has no effect without memory-limit (%s: every zone stays in memory, so there is no hot list to warm from)\n", why);
    if (db->warm_before_serve && no_limit)
        kc_warning(&t, DC_CONF_DATABASE_WARM, "database: warm-before-serve only waits for the directory to be loaded without memory-limit (%s: every zone is read at the start)\n", why);
    /* 0.7 store S2: the directory of the zone store: karidns makes the last component of an explicit directory (mode 0700, the user it runs as) and refuses to start when it cannot use it */
    bool sdflt = false;
    const char *sdir = db_store_dir_cfg(cfg, &sdflt, NULL);        /* (as the server resolves it: database { store }, else options { zone-store }; the default directory is not checked) */
    if (sdir && !sdflt) {
        struct stat ssb;
        if (stat(sdir, &ssb) == 0) {
            if (!S_ISDIR(ssb.st_mode)) {
                kc_error(&t, DC_CONF_DATABASE, "database store '%s' is not a directory\n", sdir);
            } else {
                /* the owner and mode rules of the start (store_dir_owner_ok(), the function db_store_frontend_open() uses): root starts karidns and hands the directory to
                 * `user`, so it must belong to root or to that user and not be writable by group or others; a start by a user needs a directory of that user */
                uid_t run_uid = (uid_t)-1;
                if (cfg->user) {
                    struct passwd *rpw = getpwnam(cfg->user);
                    if (rpw) run_uid = rpw->pw_uid;
                }
                bool priv = geteuid() == 0 || run_uid != (uid_t)-1;
                char own[200];
                if (!store_dir_owner_ok(&ssb, priv, run_uid, geteuid(), own, sizeof(own)))
                    kc_error(&t, DC_CONF_DATABASE, "database store '%s' %s; karidns refuses to start\n", sdir, own);
            }
        } else if (errno == ENOENT) {
            char par[PATH_MAX];
            const char *sl = strrchr(sdir, '/');
            if (!sl) snprintf(par, sizeof(par), ".");
            else if (sl == sdir) snprintf(par, sizeof(par), "/");
            else snprintf(par, sizeof(par), "%.*s", (int)(sl - sdir), sdir);
            if (stat(par, &ssb) != 0 || !S_ISDIR(ssb.st_mode))
                kc_error(&t, DC_CONF_DATABASE, "database store '%s' does not exist and neither does its parent directory '%s' (karidns makes the last component only)\n", sdir, par);
        }
    }
    /* B7a: without acl-ceiling the ACLs a database zone carries (allow-transfer, allow-update from the metadata or a profile)
     * refuse every client; the zones still answer queries */
    if (db->acl_ceiling_count == 0 && db->acl_ceiling_keys_count == 0)
        kc_warning(&t, DC_CONF_DATABASE_ACL_CEILING, "database: no acl-ceiling; the ACLs of database zones (zone transfers, dynamic updates) refuse every "
                       "client until one is set (acl-ceiling { 192.0.2.0/24; key \"name\"; };)\n");
    /* B7b: acl-ceiling-match all needs both kinds of entry to say anything; with one kind that kind decides, as with any */
    else if (db->acl_ceiling_match == ACL_MATCH_ALL && (db->acl_ceiling_count == 0 || db->acl_ceiling_keys_count == 0))
        kc_warning(&t, DC_CONF_DATABASE_ACL_CEILING_MATCH, "database: acl-ceiling-match all has no effect: acl-ceiling lists only %s, and that kind alone decides\n",
                   db->acl_ceiling_count == 0 ? "keys" : "addresses");

    /* sources */
    if (sqlite) {
        if (db->database_file) kc_check_sqlite_file(&t, "database", db->database_file);
        for (const view_config_t *v = cfg->views; v; v = v->next)
            if (v->database_file) {
                char what[KARIDNS_VIEW_NAME_MAX + 16];
                snprintf(what, sizeof(what), "view '%s'", v->name);
                kc_check_sqlite_file(&t, what, v->database_file);
            }
        if (db->server_id)
            kc_warning(&t, DC_CONF_DATABASE_SERVER_ID_SQLITE, "database: server-id is for driver postgresql (ignored with sqlite3)\n");
    } else if (db->conninfo_file) {
        struct stat cs;
        if (stat(db->conninfo_file, &cs) != 0) {
            kc_error(&t, DC_CONF_DATABASE_CONNINFO_FILE, "database conninfo-file '%s': %s\n", db->conninfo_file, strerror(errno));
        } else {
            mode_t m = cs.st_mode & 0777;
            if (m != 0600 && m != 0400)
                kc_error(&t, DC_CONF_DATABASE_CONNINFO_MODE, "database conninfo-file '%s' has mode %04o; it must be 0600 or 0400\n", db->conninfo_file,
                         (unsigned)m);
            if (have_uid && cs.st_uid != loader_uid)
                kc_error(&t, DC_CONF_DATABASE_CONNINFO_OWNER, "database conninfo-file '%s' is owned by uid %u; it must belong to the loader user '%s'\n",
                         db->conninfo_file, (unsigned)cs.st_uid, db->loader_user);
            FILE *cf = fopen(db->conninfo_file, "r");
            if (cf) {
                char line[2048], all[4096];
                size_t used = 0;
                all[0] = '\0';
                while (fgets(line, sizeof(line), cf)) {                   /* '#' starts a comment line, like the loader reads the file */
                    const char *l = line;
                    while (*l == ' ' || *l == '\t') l++;
                    if (*l == '#') continue;
                    size_t n = strcspn(line, "\r\n");
                    if (used + n + 2 > sizeof(all)) break;
                    memcpy(all + used, line, n);
                    used += n;
                    all[used++] = ' ';
                    all[used] = '\0';
                }
                fclose(cf);
                bool verify = kc_conninfo_verify_full(all);
                if (!kc_conninfo_unix_socket(all) && !verify)
                    kc_warning(&t, DC_CONF_DATABASE_CONNINFO_TLS, "database conninfo-file '%s' has neither a UNIX socket host nor sslmode=verify-full\n",
                               db->conninfo_file);
            }
        }
    }
    /* B11: the id under which this server writes its row of karidns_server_status (release plan 4.8): server-id, else the host name.
     * The column holds 1..64 bytes (the parser limits server-id to that).  (sqlite3: warned about above.) */
    if (db->driver && !sqlite) {
        if (db->server_id) {
            size_t n = strlen(db->server_id);
            bool odd = false;
            for (size_t i = 0; i < n; i++) {
                unsigned char ch = (unsigned char)db->server_id[i];
                if (!isalnum(ch) && ch != '.' && ch != '-' && ch != '_' && ch != ':') odd = true;
            }
            if (odd)       /* the length (1..64 bytes) is checked by the parser */
                kc_warning(&t, DC_CONF_DATABASE_SERVER_ID_CHARS, "database: server-id '%s' has characters other than ASCII letters, digits and . - _ : ; use only those, "
                               "so that it reads the same in every tool and tables of other character sets take it\n", db->server_id);
        } else {
            char h[256];
            if (gethostname(h, sizeof(h)) == 0) {
                h[sizeof(h) - 1] = '\0';
                size_t n = strlen(h);
                if (n == 0 || n > 64)
                    kc_warning(&t, DC_CONF_DATABASE_SERVER_ID_HOST, "database: server-id is not set and the host name has %zu bytes (karidns_server_status takes 1 to 64): "
                                   "a server with reload requests (karidns_reload_requests) cannot report its status; set server-id\n", n);
            }
        }
        /* B11b (D-B11-3): server-id is the signal that several servers may read this database.  An alias-resolver expands ALIAS
         * records at query time, so what each server answers for an ALIAS name depends on its resolver and the moment of the lookup;
         * the SOA serials and the zone transfers (which carry the ALIAS RR itself) stay the same.  (A resolver that a zone's profile
         * text names is not visible here.  LUA records are never run, so they are the same everywhere.) */
        if (db->server_id && (db->alias_resolver_count > 0 || cfg->alias_resolvers_count > 0))
            kc_warning(&t, DC_CONF_DATABASE_ALIAS_RESOLVER, "database: server-id is set and alias-resolver expands ALIAS records: the A and AAAA answers at an ALIAS name depend on "
                           "the resolver and the moment of the lookup, so two servers that share this database can answer differently "
                           "(SOA serials and zone transfers are the same); see karidns(8) \"Several servers on one PostgreSQL database\"\n");
    }
    return t.errors;
}

/* does the list (or a list inside it) have a negated element next to key elements? the order of its elements then decides who is let in */
KARIDNS_TOOL_FN bool kc_aml_negation(const aml_t *l, int depth) {
    if (!l || depth > AML_MAX_DEPTH) return false;
    for (int i = 0; i < l->count; i++) {
        const aml_elem_t *e = &l->elems[i];
        if (e->neg && e->kind != AML_E_KEY) return true;
        if (e->kind == AML_E_LIST && kc_aml_negation(e->u.list, depth + 1)) return true;
    }
    return false;
}

/* A written allow-transfer with a port or a transport in front of it (where: "options", "View 'v'", "Zone 'z'").  What the server refuses is reported by the parser */
static void kc_transfer_only(const server_config_t *cfg, const char *where, const acl_set_t *s) {
    const xfr_only_t *const only = &s->transfer_only;
    char stmt[64];
    if (!s->transfer || (only->port == 0 && only->transport == XFR_OVER_ANY)) return;
    (void)xfr_only_text(only, stmt, sizeof(stmt));
    if (!aml_admits_unsigned(s->transfer) && !aml_lists_key(s->transfer)) return;      /* ({ none; }: nobody is meant to transfer) */
    const xfr_only_listeners_t n = xfr_only_listeners(cfg, only);
    if (n.listeners == 0)
        dns_diag(DIAG_WARNING, DC_CONF_ACL_TRANSFER_LISTENER, NULL, 0, "%s: no listener fits '%s': nobody can transfer with it\n", where, stmt);
    if (only->transport != XFR_OVER_TLS) return;
    if (n.listeners > 0 && n.with_tls13 == 0)
        dns_diag(DIAG_WARNING, DC_CONF_ACL_TRANSFER_TLS12, NULL, 0, "%s: '%s', but the tls statements of its listeners allow TLSv1.2 only, and a zone transfer needs TLSv1.3 (RFC 9103 section 7.2)\n", where, stmt);
    if (!aml_lists_key(s->transfer)) {
        if (n.with_ca > 0)
            dns_diag(DIAG_NOTE, DC_CONF_ACL_TRANSFER_TLS_CERT, NULL, 0, "%s: '%s' names no key: a client certificate is enough to transfer.  A list that asks for a key as well, { key \"k\"; } or { !{ !192.0.2.0/24; any; }; key \"k\"; }, "
                            "keeps the zone secret even from somebody who has taken over karidns-tls, the process that checks the certificates\n", where, stmt);
        return;
    }
    if (aml_admits_unsigned(s->transfer))
        dns_diag(DIAG_WARNING, DC_CONF_ACL_TRANSFER_TLS_UNSIGNED, NULL, 0, "%s: '%s' lists addresses beside its keys: BIND lets a client at these addresses transfer unsigned, karidns wants a TSIG "
                        "with one of the keys (or a client certificate) from everybody\n", where, stmt);
    else if (!s->transfer->has_addr)
        dns_diag(DIAG_NOTE, DC_CONF_ACL_TRANSFER_TLS_ANYWHERE, NULL, 0, "%s: '%s' names a key and no address: a client at any address may transfer with the key.  RFC 9103 section 7.5 asks for an "
                        "address list as well, for example { !{ !192.0.2.0/24; any; }; key \"k\"; }\n", where, stmt);
}

/* Append printf text to the malloc'd line *buf (a list of addresses is one message, so karicheck --json carries it as one).  *len is the
 * length so far (0 with *buf NULL at the start); (size_t)-1 after an allocation failure, when *buf is NULL and nothing more is added. */
static void kc_catf(char **buf, size_t *len, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void kc_catf(char **buf, size_t *len, const char *fmt, ...) {
    if (*len == (size_t)-1) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    char *nb = n < 0 ? NULL : realloc(*buf, *len + (size_t)n + 1);
    if (!nb) {
        free(*buf);
        *buf = NULL;
        *len = (size_t)-1;
        return;
    }
    va_start(ap, fmt);
    vsnprintf(nb + *len, (size_t)n + 1, fmt, ap);
    va_end(ap);
    *buf = nb;
    *len += (size_t)n;
}

/* 0.6.0: a key of control-channel { keys { } } that is also a TSIG key anywhere: a secondary, an updater or a primary that holds the secret
 * for zone transfers could then control the server.  Give the control channel a key of its own. */
static void kc_control_key_notes(const server_config_t *cfg) {
    char where[300];
    for (int i = 0; i < cfg->control.nkeys; i++) {
        const control_key_t *k = &cfg->control.keys[i];
        if (config_tsig_key_used(cfg, k->name, where, sizeof(where)))
            dns_diag_at(DIAG_WARNING, DC_CONF_CONTROL_KEY_TSIG, k->loc, "%s: control-channel: key '%s' is also used for TSIG (%s): whoever holds it for DNS can also control the "
                            "server. Use a key of its own for the control channel\n", k->loc, k->name, where);
    }
}

/* Batch 4: the transfer / NOTIFY options of BIND 9.20 and the places where KariDNS differs.  The lines go to stderr like the warnings. */
static void kc_xfr_notes(const server_config_t *cfg) {
    if (cfg->startup_notify_rate_set)
        dns_diag(DIAG_NOTE, DC_CONF_STARTUP_NOTIFY_RATE, NULL, 0, "options: startup-notify-rate %u is accepted but has no effect: KariDNS sends no NOTIFY when it starts (only after a "
                        "zone has changed or a secondary has transferred it)\n", (unsigned)cfg->startup_notify_rate);
    if (cfg->transfers_in_set && cfg->transfers_in == 0)
        dns_diag(DIAG_WARNING, DC_CONF_TRANSFERS_IN_ZERO, NULL, 0, "options: transfers-in 0: no zone is transferred in\n");

    if (cfg->tls_listen_count > 0 && cfg->transfers_out_set && (cfg->transfers_out == 0 || cfg->transfers_out > TLS_XFER_CHANNELS))
        dns_diag(DIAG_NOTE, DC_CONF_TRANSFERS_OUT_TLS, NULL, 0, "options: transfers-out %u: over TLS at most %u transfers run at the same time\n", (unsigned)cfg->transfers_out, TLS_XFER_CHANNELS);

    if (cfg->transfers_per_ns_set && cfg->transfers_per_ns == 0)
        dns_diag(DIAG_WARNING, DC_CONF_TRANSFERS_PER_NS_ZERO, NULL, 0, "options: transfers-per-ns 0: no zone is transferred in\n");
    if (cfg->xfr_source_count > 0) {
        char *line = NULL;
        size_t ll = 0;
        kc_catf(&line, &ll, "Source addresses (bound at start-up; a new one needs a restart):");
        for (int i = 0; i < cfg->xfr_source_count; i++) {
            const xfr_source_t *s = &cfg->xfr_sources[i];
            kc_catf(&line, &ll, " %s (%s%s%s)", s->text, s->notify ? "NOTIFY" : "", s->notify && s->xfer ? "+" : "", s->xfer ? "transfer" : "");
        }
        if (line) dns_diag(DIAG_INFO, DC_CONF_XFR_SOURCE_LIST, NULL, 0, "%s\n", line);
        free(line);
    }
    /* batch 5: a view that has server statements of its own does not use the top-level ones (BIND takes the first list that exists) */
    if (cfg->servers)
        for (const view_config_t *sv = cfg->views; sv; sv = sv->next)
            if (sv->servers)
                dns_diag(DIAG_NOTE, DC_CONF_VIEW_SERVERS_OVERRIDE, NULL, 0, "View '%s': it has server statements of its own, so the top-level server statements do not apply in this view "
                                "(BIND uses the view's list, not both)\n", sv->name);
    const view_config_t *zv;
    const zone_config_t *z;
    CONFIG_FOR_EACH_ZONE(cfg, zv, z) {
        dns_diag_set_zone(z->domain, zv->name);              // JSON mode: the zone and view the messages below are about
        const zone_ext_t *zx = zext(z);
        bool sec = z->type && (strcasecmp(z->type, "slave") == 0 || strcasecmp(z->type, "secondary") == 0);
        bool pri = z->type && strcasecmp(z->type, "master") == 0;
        xfr_eff_t e;
        xfr_opts_effective(cfg, z, zv->name, &e);
        if (zx->xo && pri) {
            const uint32_t sec_only = XO_MIN_REFRESH | XO_MAX_REFRESH | XO_MIN_RETRY | XO_MAX_RETRY | XO_XFER_TIME_IN | XO_XFER_IDLE_IN |
                                      XO_B_MULTI_MASTER | XO_B_TRY_TCP_REFRESH | XO_B_REQUEST_IXFR | XO_B_REQUEST_EXPIRE | XO_B_IXFR_MISSING_AXFR;
            if ((zx->xo->set & sec_only) || zx->xo->src[XSRC_XFER4].state || zx->xo->src[XSRC_XFER6].state)
                dns_diag(DIAG_NOTE, DC_CONF_ZONE_SECONDARY_OPTIONS_ON_PRIMARY, NULL, 0, "Zone '%s': the refresh and inbound-transfer options (min/max-refresh-time, min/max-retry-time, max-transfer-*-in, "
                                "multi-master, request-ixfr, ixfr-missing-record, request-expire, try-tcp-refresh, transfer-source) have no effect in a primary zone\n",
                        z->domain);
        }
        if (sec) {
            if (e.multi_master && zx->masters_count < 2)
                dns_diag(DIAG_NOTE, DC_CONF_ZONE_MULTI_MASTER, NULL, 0, "Zone '%s': multi-master has no effect with fewer than two primaries (BIND looks at it only then)\n", z->domain);
            if (e.min_refresh > e.max_refresh)
                dns_diag(DIAG_WARNING, DC_CONF_ZONE_REFRESH_RANGE, NULL, 0, "Zone '%s': min-refresh-time %u is larger than max-refresh-time %u: the refresh interval is always %u\n",
                        z->domain, (unsigned)e.min_refresh, (unsigned)e.max_refresh, (unsigned)e.max_refresh);
            if (e.min_retry > e.max_retry)
                dns_diag(DIAG_WARNING, DC_CONF_ZONE_RETRY_RANGE, NULL, 0, "Zone '%s': min-retry-time %u is larger than max-retry-time %u: the retry interval is always %u\n",
                        z->domain, (unsigned)e.min_retry, (unsigned)e.max_retry, (unsigned)e.max_retry);
        }
    }
}

#define KC_PEM_MAX (1024 * 1024)       /* PEM_MAX of tls_proxy.c */

/* 0.8 A3: the text of a file of a tls statement (NUL terminated); NULL after reporting (`sev`, and `unused` behind the text).  sys: it is that of the CAs of the system: without it they come from their directory, as in karidns */
static char *kc_tls_text(int sev, const char *unused, const char *name, const char *what, const char *path, bool sys, size_t *n) {
    struct stat st;
    const char *why = NULL;
    char *txt = NULL;
    FILE *f = NULL;
    *n = 0;
    if (stat(path, &st) != 0) {
        why = strerror(errno);
        if (sys && errno == ENOENT && (txt = tls_sysca_read(path = TLS_SYSTEM_CA_DIR, n, &why))) return txt;
    }
    else if (!S_ISREG(st.st_mode)) why = "not a regular file";
    else if (!(f = fopen(path, "r"))) why = strerror(errno);
    else if (!(txt = malloc(KC_PEM_MAX + 1))) why = "out of memory";
    else {
        *n = fread(txt, 1, KC_PEM_MAX, f);
        txt[*n] = '\0';
        if (ferror(f)) why = strerror(errno);
        else if (*n == KC_PEM_MAX) why = "the file is larger than 1 MB";
    }
    if (f) fclose(f);
    if (!why) return txt;
    free(txt);
    dns_diag(sev, DC_CONF_TLS_FILE, NULL, 0, "tls '%s': %s '%s': %s%s\n", name, what, path, why, unused);
    return NULL;
}

/* One tls statement, by what karidns-tls does with it (tls_ctx.c): the settings, every certificate of cert-file and ca-file, the key.  BIND 9.20: check_tls_defintion() of
 * lib/isccfg/check.c, which looks at the two cipher strings of every statement, and the start of named, which reads the files of those that a listener uses: karidns starts
 * without the others too, so what is wrong with their files is a warning.  peer: primaries or NOTIFY targets name it, so the context of a client is made of it, with the CAs that it needs (check, tls_verify_of()) */
static bool kc_tls_profile(const tls_profile_t *t, bool used, bool peer, tls_verify_t check) {
    const int sev = used ? DIAG_ERROR : DIAG_WARNING;
    const char *const unused = used ? "" : peer ? " (karidns starts, and does not reach the primaries and NOTIFY targets that name this statement)" : " (no listener uses this statement)";
    static const char *const file[3] = { "cert-file", "key-file", "ca-file" };
    const char *const path[3] = { t->cert_file, t->key_file, peer && check == TLS_V_SYSTEM_NAME ? TLS_SYSTEM_CA : t->ca_file };
    char *txt[3] = { NULL, NULL, NULL };
    size_t len[3] = { 0, 0, 0 };
    bool ok = true;
    for (int i = 0; i < 3; i++)
        if (path[i] && !(txt[i] = kc_tls_text(sev, unused, t->name, file[i], path[i], i == 2 && peer && check == TLS_V_SYSTEM_NAME, &len[i]))) ok = !used && ok;
    tls_ctx_msg_t m;
    memset(&m, 0, sizeof(m));
    m.protocols = t->protocols;
    m.session_tickets = 1;
    snprintf(m.ciphers, sizeof(m.ciphers), "%s", t->ciphers ? t->ciphers : "");
    snprintf(m.cipher_suites, sizeof(m.cipher_suites), "%s", t->cipher_suites ? t->cipher_suites : "");
    m.check = (uint8_t)check;              /* (the same numbers: dns_tls_sup.c) */
    /* (a file that is missing was reported; the rest is looked at all the same).  As a listener uses it, and as a connection to a peer does */
    bool said = false;
    for (int client = 0; client < 2 && !said; client++) {
        if (client ? !peer || (path[2] && !txt[2]) : peer && !used) continue;
        const tls_pem_t pem = { txt[0], txt[0] ? txt[1] : NULL, client || t->ca_file ? txt[2] : NULL, len[0], len[1], len[2] };
        char info[400], err[400];
        tls_bad_t bad;
        SSL_CTX *const ctx = client ? tls_ctx_build_client(&m, &pem, info, sizeof(info), &bad, err, sizeof(err)) : tls_ctx_build(&m, &pem, info, sizeof(info), &bad, err, sizeof(err));
        SSL_CTX_free(ctx);
        if (ctx) continue;
        said = true;
        const bool files = bad == TLS_BAD_CERT || bad == TLS_BAD_KEY || bad == TLS_BAD_CA || bad == TLS_BAD_MATCH;
        if (used || !files) ok = false;
        if (bad == TLS_BAD_CERT || bad == TLS_BAD_KEY || bad == TLS_BAD_CA) {
            const int i = bad == TLS_BAD_CERT ? 0 : bad == TLS_BAD_KEY ? 1 : 2;
            dns_diag(sev, DC_CONF_TLS_FILE, NULL, 0, "tls '%s': %s '%s': %s%s\n", t->name, file[i], path[i], err, unused);
        } else if (bad == TLS_BAD_MATCH) {
            dns_diag(sev, DC_CONF_TLS_KEY_MISMATCH, NULL, 0, "tls '%s': the private key '%s' does not belong to the certificate '%s'%s\n", t->name, t->key_file, t->cert_file, unused);
        } else {
            dns_diag(DIAG_ERROR, DC_CONF_TLS_CIPHERS, NULL, 0, "tls '%s': %s\n", t->name, err);
        }
    }
    X509 *crt = NULL;
    BIO *b = txt[0] ? BIO_new_mem_buf(txt[0], (int)len[0]) : NULL;
    if (b) crt = PEM_read_bio_X509_AUX(b, NULL, NULL, NULL);
    if (crt && (X509_cmp_current_time(X509_get0_notAfter(crt)) < 0 || X509_cmp_current_time(X509_get0_notBefore(crt)) > 0))
        dns_diag(DIAG_WARNING, DC_CONF_TLS_EXPIRED, NULL, 0, "tls '%s': the certificate '%s' has expired or is not valid yet (clients that verify it refuse the connection)\n", t->name, t->cert_file);
    X509_free(crt);
    BIO_free(b);
    ERR_clear_error();
    for (int i = 0; i < 3; i++) {
        if (txt[i]) OPENSSL_cleanse(txt[i], len[i]);
        free(txt[i]);
    }
    return ok;
}

/* A list of primaries or NOTIFY targets: how many have a `tls`, how many have not, and the first that has one without a key */
static void kc_tls_count(const notify_target_t *t, int n, int *with, int *without, const notify_target_t **unsigned_one) {
    for (int i = 0; i < n; i++) {
        if (t[i].via.way != PEER_TLS) {
            ++*without;
            continue;
        }
        ++*with;
        if (!t[i].key && !*unsigned_one) *unsigned_one = &t[i];
    }
}

/* The peers that are reached over TLS (0.8 A3).  That one is not verified is no finding: it is what the statement says, as in BIND 9.20 */
static void kc_tls_peers(const server_config_t *cfg) {
    const view_config_t *v;
    const zone_config_t *z;
    const notify_target_t *bare = NULL;
    bool primaries = false;
    CONFIG_FOR_EACH_ZONE(cfg, v, z) {
        const zone_ext_t *const x = zext(z);
        int with = 0, without = 0;
        kc_tls_count(x->masters, x->masters_count, &with, &without, &bare);
        primaries = primaries || with > 0;
        if (with > 0 && without > 0)
            dns_diag(DIAG_WARNING, DC_CONF_TLS_PEERS_MIXED, NULL, 0, "Zone '%s': %d of its primaries have a tls and %d have none: whoever answers first gives the zone, also in clear text (RFC 9103 section 11 wants one policy for all)\n",
                     z->domain, with, without);
        const notify_target_t *list;
        const int n = also_notify_effective(cfg, z, v->name, &list);
        with = without = 0;
        kc_tls_count(list, n, &with, &without, &bare);
        const notify_mode_t mode = notify_mode_effective(cfg, z, v->name);
        if (with > 0 && mode != NOTIFY_MODE_EXPLICIT && mode != NOTIFY_MODE_NO)
            dns_diag(DIAG_NOTE, DC_CONF_TLS_NOTIFY_CLEAR, NULL, 0, "Zone '%s': also-notify has a tls, and the NS hosts of the zone get a NOTIFY in clear text as well (notify explicit; leaves them out)\n", z->domain);
    }
    if (bare)
        dns_diag(DIAG_NOTE, DC_CONF_TLS_PEERS_UNSIGNED, NULL, 0, "%s (tls '%s'), and maybe others, has no TSIG key: TLS protects a transfer on its way, a key its content (docs/karidns.md)\n", bare->ip, bare->via.tls);
    if (primaries && cfg->transfers_in_set && cfg->transfers_in > TLS_PEER_XFERS)
        dns_diag(DIAG_NOTE, DC_CONF_TRANSFERS_IN_TLS, NULL, 0, "options: transfers-in %u: at most %u transfers from primaries with a tls run at the same time, the others wait\n", (unsigned)cfg->transfers_in, TLS_PEER_XFERS);
}

/* The certificates of the tls statements, as karidns-tls will find them, and the program itself.  false: an error was reported */
static bool kc_tls_check(const server_config_t *cfg) {
    bool ok = true, peers;
    const uint32_t peer_bits = tls_peer_profiles(cfg, &peers);
    for (int i = 0; i < cfg->tls_profile_count; i++) {
        bool used = false;
        for (int l = 0; l < cfg->tls_listen_count; l++) used = used || cfg->tls_listen[l].profile == i;
        if (!kc_tls_profile(&cfg->tls_profiles[i], used, peer_bits >> i & 1, tls_verify_of(cfg, cfg->tls_profiles[i].name))) ok = false;
        if (used && cfg->tls_profiles[i].ca_file && cfg->tls_profiles[i].session_tickets_set && cfg->tls_profiles[i].session_tickets)
            dns_diag(DIAG_NOTE, DC_CONF_TLS_TICKETS, NULL, 0, "tls '%s': session-tickets yes has no effect beside ca-file: the certificate of a client is checked at every connection\n", cfg->tls_profiles[i].name);
    }
    if (cfg->tls_listen_count > 0 || peers) {
        char err[600];
        int fd = exec_file_open_checked(cfg_tls_proxy_path(cfg), geteuid(), "karidns-tls", "this user", err, sizeof(err));
        if (fd >= 0) close(fd);
        else {
            dns_diag(DIAG_ERROR, DC_CONF_TLS_PROGRAM, NULL, 0, "%s; karidns refuses to start\n", err);
            ok = false;
        }
    }
    if (peers) kc_tls_peers(cfg);
    if (cfg->tls_listen_count > 0) {
        struct rlimit rl;
        const unsigned long need = (unsigned long)cfg_tls_clients(cfg) + TLS_FDS_BESIDE;      /* (dns_tls_sup.c clients_possible(); the server says it itself with its own limit) */
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_max != RLIM_INFINITY && (unsigned long)rl.rlim_max < need)
            dns_diag(DIAG_WARNING, DC_CONF_TLS_CLIENTS, NULL, 0, "options: tls-clients %u needs %lu open files for karidns-tls, and the limit here is %lu: a server with that limit takes fewer clients over TLS\n",
                     (unsigned)cfg_tls_clients(cfg), need, (unsigned long)rl.rlim_max);
        char *line = NULL;
        size_t ll = 0;
        kc_catf(&line, &ll, "Listening (DNS over TLS) on:");
        for (int i = 0; i < cfg->tls_listen_count; i++) {
            const tls_listen_t *l = &cfg->tls_listen[i];
            kc_catf(&line, &ll, l->a.family == AF_INET6 ? " [%s]:%u (tls '%s')" : " %s:%u (tls '%s')", l->a.text, (unsigned)l->a.port, cfg->tls_profiles[l->profile].name);
        }
        if (line) dns_diag(DIAG_INFO, DC_CONF_LISTEN, NULL, 0, "%s\n", line);
        free(line);
    }
    return ok;
}

/* A directory of the remote control channel.  why NULL: it is right; "": it cannot be looked at with these rights */
static const char *kc_remote_dir(const char *path, uid_t owner, mode_t forbidden, mode_t exact, bool empty) {
    struct stat st;
    if (stat(path, &st) != 0) return errno == EACCES ? "" : errno == ENOENT ? "does not exist" : strerror(errno);
    if (!S_ISDIR(st.st_mode)) return "is not a directory";
    if (st.st_uid != owner) return "has the wrong owner";
    if (exact && (st.st_mode & 07777) != exact) return "must have mode 0700";
    if (st.st_mode & forbidden) return "can be written by others";
    DIR *const d = empty ? opendir(path) : NULL;
    int n = 0;
    while (d && readdir(d)) n++;
    if (d) closedir(d);
    return n > 2 ? "is not empty" : NULL;
}

/* Root can open any directory; the user that the program runs as needs a way to it.  0, or the errno of that user; -1: it was not tried */
static int kc_remote_reach(const char *path, const program_guard_who_t *who) {
    int st = 0;
    fflush(NULL);
    const pid_t pid = fork();
    if (pid == 0) {
        if (setgroups(0, NULL) != 0 || setgid(who->gid) != 0 || setuid(who->uid) != 0) _exit(255);
        const int fd = open(path, O_RDONLY | O_DIRECTORY);
        _exit(fd >= 0 ? 0 : errno > 0 && errno < 255 ? errno : 255);
    }
    while (pid > 0 && waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return pid > 0 && WIFEXITED(st) && WEXITSTATUS(st) != 255 ? WEXITSTATUS(st) : -1;
}

/* `karidns-ctrl --self-test`, as the user that it runs as: its last line in out.  false: it was not run, or failed */
static bool kc_remote_self_test(const char *path, bool drop, const program_guard_who_t *who, char *out, size_t cap) {
    static const char *const argv[] = { "karidns-ctrl", "--self-test", NULL };
    int fds[2], st = 0;
    size_t n = 0;
    ssize_t r;
    snprintf(out, cap, "it said nothing");
    if (pipe(fds) != 0) return false;
    const pid_t pid = kc_loader_spawn(path, argv, drop, who->uid, who->gid, fds[1], true);
    close(fds[1]);
    while (pid > 0 && (r = read(fds[0], out + n, cap - 1 - n)) > 0 && (n += (size_t)r) < cap - 1) {}
    close(fds[0]);
    if (pid <= 0) return false;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    if (n > 0) out[n] = '\0';
    char *const nl = strchr(out, '\n');
    if (nl) *nl = '\0';
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

/* options { remote-control { } } (0.8 B1), as dns_ctrl_sup.c and karidns-ctrl will find it.  false: an error was reported */
static bool kc_remote_check(const server_config_t *cfg) {
    const remote_control_config_t *const r = &cfg->remote;
    program_guard_live_t live;
    program_guard_who_t who[2];
    char err[700], dir[KARIDNS_DB_PATH_MAX + 1];
    bool ok = true;
    if (!r->present) return true;
    program_guard_live_from_cfg(cfg, kc_ident_lookup, kc_group_lookup, NULL, &live);
    const bool users = remote_control_users_check(cfg, &live, kc_ident_lookup, NULL, who, err, sizeof(err));
    if (!users) {
        dns_diag(DIAG_ERROR, DC_CONF_REMOTE_CONTROL_USER, NULL, 0, "%s; karidns refuses to start\n", err);
        ok = false;
    }
    const char *const path[2] = { cfg_ctrl_path(cfg), cfg_ctrl_tx_path(cfg) };
    bool file = false;
    for (int i = 0; i < 2; i++) {
        const int fd = exec_file_open_checked(path[i], geteuid(), i ? "karidns-ctrl-tx" : "karidns-ctrl", "this user", err, sizeof(err));
        if (fd >= 0) {
            close(fd);
            file = file || i == 0;
            continue;
        }
        dns_diag(DIAG_ERROR, DC_CONF_REMOTE_CONTROL_PROGRAM, NULL, 0, "%s (package karidns-ctrl); karidns refuses to start\n", err);
        ok = false;
    }
    /* never as root, and as nobody else either than who it will be */
    const bool root = geteuid() == 0;
    if (file && root && !users) dns_diag(DIAG_NOTE, DC_CONF_REMOTE_CONTROL_NOT_RUN, NULL, 0, "remote-control: karidns-ctrl --self-test was not run: there is no user to run it as\n");
    else if (file && !kc_remote_self_test(path[0], root, &who[0], err, sizeof(err))) {
        dns_diag(DIAG_ERROR, DC_CONF_REMOTE_CONTROL_SELF_TEST, NULL, 0, "remote-control: '%s --self-test': %s; the server starts, but without remote control\n", path[0], err);
        ok = false;
    }
    if (users) {
        const char *why = kc_remote_dir(cfg_ctrl_state_dir(cfg), who[0].uid, 0, 0700, false);
        const int e = !why && root ? kc_remote_reach(cfg_ctrl_state_dir(cfg), &who[0]) : 0;
        if (e > 0) {
            snprintf(err, sizeof(err), "cannot be opened by its user: %s (look at the directories above it)", strerror(e));
            why = err;
        }
        if (why && why[0]) {
            dns_diag(DIAG_ERROR, DC_CONF_REMOTE_CONTROL_DIRECTORY, NULL, 0, "remote-control: state-dir '%s' %s (owner '%s', mode 0700); there will be no remote control\n", cfg_ctrl_state_dir(cfg), why, r->user);
            ok = false;
        } else if (why) {
            dns_diag(DIAG_NOTE, DC_CONF_REMOTE_CONTROL_NOT_RUN, NULL, 0, "remote-control: state-dir '%s' cannot be looked at by this user\n", cfg_ctrl_state_dir(cfg));
        }
    }
    const char *const empty = kc_remote_dir("/var/empty", 0, 022, 0, true);
    if (empty && empty[0]) {
        dns_diag(DIAG_ERROR, DC_CONF_REMOTE_CONTROL_DIRECTORY, NULL, 0, "remote-control: /var/empty %s: karidns-ctrl-tx is locked into it and does not start\n", empty);
        ok = false;
    }
    snprintf(dir, sizeof(dir), "%s", cfg_ctrl_socket(cfg));
    char *const slash = strrchr(dir, '/');
    slash[slash == dir ? 1 : 0] = '\0';
    const char *const sd = kc_remote_dir(dir, 0, 022, 0, false);
    if (sd && sd[0] && !(errno == ENOENT && strcmp(dir, "/var/run/karidns") == 0)) {      /* (made by the server at its start) */
        dns_diag(DIAG_ERROR, DC_CONF_REMOTE_CONTROL_DIRECTORY, NULL, 0, "remote-control: the directory of admin-socket, '%s', %s: it must belong to root and only root may write there; karidns refuses to start\n", dir, sd);
        ok = false;
    }
    if (r->ceiling & (CTRL_CEIL_RELOAD | CTRL_CEIL_RECONFIG))
        dns_diag(DIAG_NOTE, DC_CONF_REMOTE_CONTROL_CEILING, NULL, 0, "remote-control: permissions-ceiling allows %s: a peer with that right can make the server read its files again (it cannot change them)\n",
                 r->ceiling & CTRL_CEIL_RELOAD ? "reload" : "reconfig");
    if (!r->allow_set)
        dns_diag(DIAG_NOTE, DC_CONF_REMOTE_CONTROL_ALLOW_FROM, NULL, 0, "remote-control: no allow-from: the port takes datagrams from everywhere (it answers enrolled peers only)\n");
    if (r->bulk_rate > 1000000000u) dns_diag(DIAG_NOTE, DC_CONF_REMOTE_CONTROL_RATE, NULL, 0, "remote-control: bulk-rate-limit is above 1G: it exists to leave room for DNS on the same interface\n");
    char *line = NULL;
    size_t ll = 0;
    kc_catf(&line, &ll, "Listening (remote control, UDP) on:");
    for (int i = 0; i < r->listen_count; i++) kc_catf(&line, &ll, r->listen[i].family == AF_INET6 ? " [%s]:%u" : " %s:%u", r->listen[i].text, (unsigned)r->listen[i].port);
    if (line) dns_diag(DIAG_INFO, DC_CONF_LISTEN, NULL, 0, "%s\n", line);
    free(line);
    return ok;
}

KARIDNS_TOOL_FN int check_config(const char *config_path, server_config_t *cfg) {
    dns_diag_set_file(config_path);
    dns_diag(DIAG_INFO, DC_CONF_LOADING, config_path, 0, "Loading config %s...\n", config_path);
    bool failed = false;
    char *buf = read_file_or_die(config_path, &failed);
    if (failed || !buf) return 1;

    /* localhost / localnets in the flat lists the parser builds are the interfaces of this host (the server takes the same snapshot at start-up) */
    aml_init_interfaces();

    if (parse_named_conf_ext(buf, config_path, cfg) != 0) {
        dns_diag(DIAG_ERROR, DC_CONF_PARSE_FAILED, config_path, 0, "Syntax error in config file: %s\n", config_path);
        free(buf);
        return 1;
    }

    /* what listen-on / listen-on-v6 / bind-address come to on this host (the interfaces of this machine, as karidns takes them at start-up) */
    if (cfg->listen_count > 0) {
        char *line = NULL;
        size_t ll = 0;
        kc_catf(&line, &ll, "Listening (UDP and TCP) on:");
        for (int li = 0; li < cfg->listen_count; li++) {
            if (cfg->listen[li].family == AF_INET6)
                kc_catf(&line, &ll, " [%s]:%u", cfg->listen[li].text, (unsigned)cfg->listen[li].port);
            else
                kc_catf(&line, &ll, " %s:%u", cfg->listen[li].text, (unsigned)cfg->listen[li].port);
        }
        if (line) dns_diag(DIAG_INFO, DC_CONF_LISTEN, NULL, 0, "%s\n", line);
        free(line);
    }

    if (!kc_tls_check(cfg) || !kc_remote_check(cfg)) {
        free(buf);
        return 1;
    }

    kc_xfr_notes(cfg);
    dns_diag_set_zone(NULL, NULL);
    kc_control_key_notes(cfg);

    if (cfg->directory) {
        /* karidns opens options { directory } at start-up and refuses to start without it */
        struct stat dst;
        if (stat(cfg->directory, &dst) != 0) {
            dns_diag(DIAG_ERROR, DC_CONF_DIRECTORY_ACCESS, NULL, 0, "options: directory '%s' cannot be accessed: %s\n", cfg->directory, strerror(errno));
            free(buf);
            return 1;
        }
        if (!S_ISDIR(dst.st_mode)) {
            dns_diag(DIAG_ERROR, DC_CONF_DIRECTORY_NOT_DIR, NULL, 0, "options: directory '%s' is not a directory\n", cfg->directory);
            free(buf);
            return 1;
        }
        if (cfg->directory[0] != '/')
            dns_diag(DIAG_WARNING, DC_CONF_DIRECTORY_RELATIVE, NULL, 0, "options: directory '%s' is a relative path (relative to the directory karidns is started in); "
                            "BIND recommends an absolute path\n", cfg->directory);
    }

    int program_zone_count = 0;
    const view_config_t *zv;
    zone_config_t *z;
    char where[DNS_NAME_TEXT_SIZE + 16];
    kc_transfer_only(cfg, "options", &cfg->acl);
    for (zv = cfg->views; zv; zv = zv->next) {
        snprintf(where, sizeof(where), "View '%s'", zv->name);
        kc_transfer_only(cfg, where, &zv->acl);
        for (z = zv->in_view_zones; z; z = z->next) {      /* (a zone that is shared with this view has a list of its own only with in-view-settings view) */
            snprintf(where, sizeof(where), "Zone '%s'", z->domain);
            kc_transfer_only(cfg, where, &zext(z)->acl);
        }
    }
    CONFIG_FOR_EACH_ZONE(cfg, zv, z) {
        dns_diag_set_zone(z->domain, zv->name);              // JSON mode: the zone and view the messages below are about
        const zone_ext_t *zx = zext(z);
        snprintf(where, sizeof(where), "Zone '%s'", z->domain);
        kc_transfer_only(cfg, where, &zx->acl);
        /* D14 (B7a): transfer-acl-match / update-acl-match only choose between the entries of an ACL */
        const aml_t *tl = config_acl_for(cfg, z, zv->name, AML_ACL_TRANSFER);   /* the zone's own list, else the view's, else options' */
        const aml_t *ul = config_acl_for(cfg, z, zv->name, AML_ACL_UPDATE);
        bool t_addr = tl ? tl->has_addr : zx->allow_transfer_count > 0;
        bool t_key = (tl ? tl->has_key : zx->tsig_keys_count > 0) || zx->tsig_key != NULL;   /* the zone's tsig-key may transfer too */
        if (zx->transfer_acl_match != ACL_MATCH_DEFAULT) {
            if (!t_addr && !t_key)
                dns_diag(DIAG_WARNING, DC_CONF_ACL_TRANSFER_MATCH, NULL, 0, "Zone '%s': transfer-acl-match has no effect without allow-transfer\n", z->domain);
            else if (!t_addr || !t_key)
                dns_diag(DIAG_WARNING, DC_CONF_ACL_TRANSFER_MATCH, NULL, 0, "Zone '%s': transfer-acl-match has no effect: allow-transfer lists only %s "
                                "(the option chooses between addresses and keys)\n",
                        z->domain, t_addr ? "addresses" : "keys");
        } else if (zx->acl.transfer && zx->acl.transfer_only.transport != XFR_OVER_TLS && tl && tl->has_addr && tl->has_key && aml_admits_unsigned(tl)) {      /* (transport tls: kc_transfer_only()) */
            /* with no transfer-acl-match the list is evaluated in BIND's way now: the first element that matches decides, so a client
             * from a listed address OR signed with a listed key is let in; it used to take the address AND the key.  (A zone's
             * tsig-key with a list of addresses only is unchanged: the request still has to be signed.)  A list that lets no address in
             * without a key, such as { !{ !net; any; }; key "k"; }, says what it means: no warning (0.7.1). */
            dns_diag(DIAG_WARNING, DC_CONF_ACL_TRANSFER_ORDER, NULL, 0, "Zone '%s': allow-transfer lists addresses and keys: it now lets in a client from a listed address "
                            "or signed with a listed key (BIND's first-match order; it used to need both). Write "
                            "'transfer-acl-match all;' in the zone to keep the old meaning, or 'any' to make this one explicit\n",
                    z->domain);
        }
        bool u_addr = ul ? ul->has_addr : zx->allow_update_count > 0;
        bool u_key = ul && ul->has_key;
        if (zx->update_acl_match != ACL_MATCH_DEFAULT) {
            if (!ul)
                dns_diag(DIAG_WARNING, DC_CONF_ACL_UPDATE_MATCH, NULL, 0, "Zone '%s': update-acl-match has no effect without allow-update\n", z->domain);
            else if (!u_addr || !u_key)
                dns_diag(DIAG_WARNING, DC_CONF_ACL_UPDATE_MATCH, NULL, 0, "Zone '%s': update-acl-match has no effect: allow-update lists only %s "
                                "(the option chooses between addresses and keys)\n", z->domain, u_addr ? "addresses" : "keys");
        } else if (zx->acl.update && u_key && kc_aml_negation(ul, 0)) {
            dns_diag(DIAG_WARNING, DC_CONF_ACL_UPDATE_ORDER, NULL, 0, "Zone '%s': allow-update has keys and negated entries: it is evaluated in BIND's first-match order now, so a "
                            "negated entry before a key refuses that key's requests (it used to let in a request signed with a listed key "
                            "whatever the addresses said). Write 'update-acl-match any;' in the zone to keep the old meaning\n", z->domain);
        }
        if (z->type && strcasecmp(z->type, "program") == 0) {
            program_zone_count++;
            if (zx->program_path) {
                const bool guarded = cfg->program_zone_mode == PROGRAM_ZONE_GUARDED;
                /* 0.8 A2: only program-zone-mode free takes options { user } for a missing program-user (the parser does it too) */
                if (!guarded && cfg->user && !zx->program_user) {
                    zone_ext_mut(z)->program_user = strdup(cfg->user);
                    zx = zext(z);
                }
                if (zx->program_path[0] != '/') {
                    dns_diag(DIAG_ERROR, DC_CONF_ZONE_PROGRAM_PATH, NULL, 0,
                        "Zone '%s': 'program' must be an absolute path (got '%s'). "
                        "A relative name would be resolved via $PATH at runtime, which is "
                        "not deterministic for a network-facing daemon.\n",
                        z->domain, zx->program_path);
                    free(buf);
                    return 1;
                }
                if (access(zx->program_path, X_OK) != 0) {
                    dns_diag(DIAG_WARNING, DC_CONF_ZONE_PROGRAM_EXEC, NULL, 0, "Zone '%s' program '%s' is not executable (access X_OK failed: %s)\n",
                            z->domain, zx->program_path, strerror(errno));
                }
                if (zx->program_user) {
                    /* P4: a program-user that is root by another name is refused by karidns (validate_program_zone_users()) */
                    char id_err[256];
                    if (identity_names_root(zx->program_user, NULL, id_err, sizeof(id_err))) {
                        dns_diag(DIAG_ERROR, DC_CONF_ZONE_PROGRAM_USER_ROOT, NULL, 0, "Zone '%s': program-user: %s; karidns refuses to start\n", z->domain, id_err);
                        free(buf);
                        return 1;
                    }
                }
                if (guarded && cfg->allow_program_zones) {
                    /* 0.8 A2: the rules of program-zone-mode guarded, the verdict karidns gives at start and the manager gives at every START of a plugin
                     * (program_zone_guard_check()).  karicheck cannot know how karidns will be started: that is the note below, not a verdict here */
                    char why[512];
                    program_guard_live_t live;
                    program_guard_live_from_cfg(cfg, kc_ident_lookup, kc_group_lookup, NULL, &live);
                    if (zx->program_user && kc_shared_account(zx->program_user))
                        dns_diag(DIAG_WARNING, DC_CONF_ZONE_PROGRAM_USER_SHARED, NULL, 0, "Zone '%s': program-user '%s' is a system account that other programs run as: program-zone-mode guarded "
                                 "kills every process of that user on the host when the plugin stops, and karidns refuses to start the plugin while anything else runs as it. "
                                 "Create a dedicated user for the plugin (pw useradd)\n", z->domain, zx->program_user);
                    switch (program_zone_guard_check(cfg, z, true, kc_ident_lookup, NULL, &live, why, sizeof(why))) {
                    case PROGRAM_GUARD_NO_USER:
                        dns_diag(DIAG_ERROR, DC_CONF_ZONE_PROGRAM_USER_UNSET, NULL, 0, "Zone '%s': %s; karidns refuses to start\n", z->domain, why);
                        free(buf);
                        return 1;
                    case PROGRAM_GUARD_UNKNOWN:
                        dns_diag(DIAG_WARNING, DC_CONF_ZONE_PROGRAM_USER_UNKNOWN, NULL, 0, "Zone '%s': %s on this host: its uid and group cannot be checked here, karidns refuses to start if it is not there\n", z->domain, why);
                        break;
                    case PROGRAM_GUARD_ROOT:
                        dns_diag(DIAG_ERROR, DC_CONF_ZONE_PROGRAM_USER_ROOT, NULL, 0, "Zone '%s': %s; karidns refuses to start\n", z->domain, why);
                        free(buf);
                        return 1;
                    case PROGRAM_GUARD_SAME_UID:
                        dns_diag(DIAG_ERROR, DC_CONF_ZONE_PROGRAM_USER_SAME, NULL, 0, "Zone '%s': %s; karidns refuses to start\n", z->domain, why);
                        free(buf);
                        return 1;
                    case PROGRAM_GUARD_SAME_GID:
                        dns_diag(DIAG_ERROR, DC_CONF_ZONE_PROGRAM_USER_GID, NULL, 0, "Zone '%s': %s; karidns refuses to start\n", z->domain, why);
                        free(buf);
                        return 1;
                    default:   /* (PROGRAM_GUARD_OK; PROGRAM_GUARD_NOT_ROOT is not asked for: karicheck passes server_is_root) */
                        break;
                    }
                }
                if (!guarded && zx->program_user && cfg->user &&
                    strcasecmp(zx->program_user, cfg->user) != 0) {
                    dns_diag(DIAG_WARNING, DC_CONF_ZONE_PROGRAM_USER_DIFFERS, NULL, 0,
                        "Zone '%s': program-user '%s' differs from options.user '%s'. "
                        "This only works if karidns itself starts as root (no prior privilege drop); "
                        "if karidns is started as a non-root user, it refuses to start "
                        "(setuid to a different non-root user is not permitted by the OS).\n",
                        z->domain, zx->program_user, cfg->user);
                }
                if (zx->program_args_count > 62) {
                    dns_diag(DIAG_ERROR, DC_CONF_ZONE_PROGRAM_ARGS, NULL, 0,
                        "Zone '%s': program-args has %d entries, but only 62 are "
                        "supported (the manager passes at most 62 to the plugin, dns_plugin_sup.c). "
                        "Reduce the argument count.\n",
                        z->domain, zx->program_args_count);
                    free(buf);
                    return 1;
                }
            } else {
                dns_diag(DIAG_ERROR, DC_CONF_ZONE_PROGRAM_MISSING, NULL, 0, "Zone '%s' has type 'program' but no 'program' path specified\n", z->domain);
                free(buf);
                return 1;
            }
        } else if (z->type && strcasecmp(z->type, "forward") == 0) {
            dns_diag(DIAG_INFO|DIAG_STDERR, DC_CONF_ZONE_FORWARD, NULL, 0, "Zone '%s': type 'forward' keeps its KariDNS meaning (this authoritative server relays the queries of the "
                            "zone to its forwarders). In BIND it is a resolver-side zone type, so a BIND configuration that relies on it is "
                            "not equivalent\n", z->domain);
            if (zx->forwarders_count == 0) {
                dns_diag(DIAG_ERROR, DC_CONF_ZONE_FORWARD_MISSING, NULL, 0, "Zone '%s' has type 'forward' but no 'forwarders' specified\n",
                        z->domain);
                free(buf);
                return 1;
            }
            // 自己ループ検知: forwarders のいずれかが自分自身の
            // listen address:port と一致していないか確認する
            for (int fi = 0; fi < zx->forwarders_count; fi++) {
                if (cfg->listen) {
                    for (int bi = 0; bi < cfg->listen_count; bi++) {
                        if (strcmp(zx->forwarders[fi].ip, cfg->listen[bi].text) == 0 &&
                            (zx->forwarders[fi].port == cfg->listen[bi].port || zx->forwarders[fi].port == 0)) {
                            dns_diag(DIAG_WARNING, DC_CONF_ZONE_FORWARD_LOOP, NULL, 0,
                                "Zone '%s': forwarder '%s:%d' appears to point back "
                                "at this server itself (self-loop risk).\n",
                                z->domain, zx->forwarders[fi].ip, zx->forwarders[fi].port);
                        }
                    }
                }
            }
        }
    }

    dns_diag_set_zone(NULL, NULL);
    if (program_zone_count > 0 && cfg->allow_program_zones && cfg->program_zone_mode == PROGRAM_ZONE_GUARDED && geteuid() != 0)
        dns_diag(DIAG_INFO|DIAG_STDERR, DC_CONF_PROGRAM_ZONES_NOT_ROOT, NULL, 0, "program-zone-mode guarded needs karidns started as root (each plugin runs as its own user, and uids and groups were checked as seen by user %u); "
                        "use program-zone-mode free; to run plugins as the server's user\n", (unsigned)geteuid());
    if (program_zone_count > 0 && !cfg->allow_program_zones) {
        dns_diag(DIAG_ERROR, DC_CONF_PROGRAM_ZONES_DISABLED, NULL, 0, "Config contains %d type 'program' zone(s), but 'allow-program-zones' is not enabled in options{}\n",
                program_zone_count);
        free(buf);
        return 1;
    }

    bool ecs_error = false;
    bool has_ecs_tags = (cfg->ecs_tag_count > 0);
    for (int ti = 0; ti < cfg->ecs_tag_count; ti++) {
        for (int ci = 0; ci < cfg->ecs_tags[ti].cidr_count; ci++) {
            if (!validate_cidr_syntax(cfg->ecs_tags[ti].cidrs[ci].cidr)) {
                dns_diag(DIAG_ERROR, DC_CONF_TAG_CIDR, NULL, 0, "Invalid CIDR '%s' in options.ecs-tags tag '%s'\n",
                        cfg->ecs_tags[ti].cidrs[ci].cidr, cfg->ecs_tags[ti].tag);
                ecs_error = true;
            }
        }
    }
    for (int ti = 0; ti < cfg->location_tag_count; ti++) {
        for (int ci = 0; ci < cfg->location_tags[ti].cidr_count; ci++) {
            if (!validate_cidr_syntax(cfg->location_tags[ti].cidrs[ci].cidr)) {
                dns_diag(DIAG_ERROR, DC_CONF_TAG_CIDR, NULL, 0, "Invalid CIDR '%s' in options.location-tags tag '%s'\n",
                        cfg->location_tags[ti].cidrs[ci].cidr, cfg->location_tags[ti].tag);
                ecs_error = true;
            }
        }
    }
    {
    const view_config_t *zcv;
    zone_config_t *zc;
    CONFIG_FOR_EACH_ZONE(cfg, zcv, zc) {
        dns_diag_set_zone(zc->domain, zcv->name);
        const zone_ext_t *zx = zext(zc);
        if (zx->ecs_tag_count > 0) has_ecs_tags = true;
        for (int ti = 0; ti < zx->ecs_tag_count; ti++) {
            for (int ci = 0; ci < zx->ecs_tags[ti].cidr_count; ci++) {
                if (!validate_cidr_syntax(zx->ecs_tags[ti].cidrs[ci].cidr)) {
                    dns_diag(DIAG_ERROR, DC_CONF_TAG_CIDR, NULL, 0, "Zone '%s': Invalid CIDR '%s' in ecs-tags tag '%s'\n",
                            zc->domain, zx->ecs_tags[ti].cidrs[ci].cidr, zx->ecs_tags[ti].tag);
                    ecs_error = true;
                }
            }
        }
        for (int ti = 0; ti < zx->location_tag_count; ti++) {
            for (int ci = 0; ci < zx->location_tags[ti].cidr_count; ci++) {
                if (!validate_cidr_syntax(zx->location_tags[ti].cidrs[ci].cidr)) {
                    dns_diag(DIAG_ERROR, DC_CONF_TAG_CIDR, NULL, 0, "Zone '%s': Invalid CIDR '%s' in location-tags tag '%s'\n",
                            zc->domain, zx->location_tags[ti].cidrs[ci].cidr, zx->location_tags[ti].tag);
                    ecs_error = true;
                }
            }
        }
    }
    }
    dns_diag_set_zone(NULL, NULL);
    if (has_ecs_tags && !cfg->ecs_enable) {
        dns_diag(DIAG_WARNING, DC_CONF_ECS_DISABLED, NULL, 0, "ecs-tags defined, but ecs-enable is not set to 'yes' in options{}\n");
    }
    if (ecs_error) {
        free(buf);
        return 1;
    }

    /* P4: options { user; group; } must not be root by another name (karidns refuses to start, resolve_run_identity()) */
    {
        char id_err[256];
        if (identity_names_root(cfg->user, cfg->group, id_err, sizeof(id_err))) {
            dns_diag(DIAG_ERROR, DC_CONF_IDENTITY_ROOT, NULL, 0, "options user / group: %s; karidns refuses to start\n", id_err);
            free(buf);
            return 1;
        }
    }

    if (kc_check_database(cfg) > 0) {
        free(buf);
        return 1;
    }

    dns_diag_plain(stdout, "[OK] Config file %s is valid.\n", config_path);
    free(buf);
    return 0;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* karicheck db [view]  (B12, beta design 7.2)                                                                    */
/* ------------------------------------------------------------------------------------------------------------- */

/* `karicheck db` links no database library.  It runs `karidns-dbloader --check` once per database the views read, as the user the
 * loader of karidns runs as (when karicheck is run by root it drops to loader-user / loader-group first, D-B12-1; otherwise it runs
 * with its own rights), reads the lines of the check protocol (dns_db_checkproto.h) from a pipe and prints them in the style of
 * `karicheck zone`.  What needs the configuration is done here, on the lines the loader sends: the restricted parse of the settings
 * texts with the key names and acl-ceiling, the views a zone is mapped to, and the zones of karidns.conf that shadow a database zone
 * (D-PRIO / D-PROG).  Everything the loader sends is untrusted (it runs with fewer rights than we may have): fields are bounded,
 * unescaped strictly, and printed through kc_pr(). */

/* printable copy of s for a message (one of four rotating buffers) */
KARIDNS_TOOL_FN const char *kc_pr(const char *s) {
    static char buf[4][600];
    static unsigned k;
    char *b = buf[k++ % 4];
    size_t i = 0;
    for (; s && s[i] && i < sizeof(buf[0]) - 4; i++) b[i] = ((unsigned char)s[i] >= 0x20 && (unsigned char)s[i] < 0x7F) ? s[i] : '?';
    if (s && s[i]) {
        b[i++] = '.';
        b[i++] = '.';
        b[i++] = '.';
    }
    b[i] = '\0';
    return b;
}

typedef struct { const view_config_t *v; bool shared; } kc_member_t;
typedef struct {
    const char *source;             /* sqlite3: the database file; postgresql: the schema (NULL: the search_path of the role) */
    kc_member_t *mem;               /* the views that read it, and whether through the shared source (karidns_domain_views decides) */
    size_t nmem, cmem;
} kc_dbsrc_t;

typedef struct {
    const server_config_t *cfg;
    const kc_dbsrc_t *src;
    const view_config_t *only;      /* karicheck db VIEW: only the zones that view gets are shown */
    const char *label;
    kc_tally_t t;
    unsigned zones;                 /* Z lines */
    bool vis;                       /* the zone of the last Z line is shown */
    char zone[DNS_NAME_TEXT_SIZE + 4];
    long long zid;
    bool have_r;
    unsigned r_errors;
    bool have_m;                    /* the M line: zones and records of the database (0.7 P-F) */
    uint64_t m_zones, m_records;
    char raw[3][160];               /* lines that are not protocol lines */
    unsigned nraw, nraw_all;
    bool overlong;
    bool zopen;                     /* JSON mode: a zones[] entry is open for the zone of the last Z line */
    dns_diag_mark_t zmark;
} kc_dbrun_t;

/* "the view 'x'", or "the default view" for the view karidns makes when the configuration has no view {} */
KARIDNS_TOOL_FN const char *kc_vdesc(const char *name) {
    static char buf[2][320];
    static unsigned k;
    char *b = buf[k++ % 2];
    if (!name || strcmp(name, "__default__") == 0) snprintf(b, sizeof(buf[0]), "the default view");
    else snprintf(b, sizeof(buf[0]), "the view '%s'", kc_pr(name));
    return b;
}

/* the message of a finding, with the database and, for a zone, the zone */
KARIDNS_TOOL_FN void kc_db_say(kc_dbrun_t *r, char level, dns_diag_code_t code, const char *zone, long long id, const char *text) {
    char head[DNS_NAME_TEXT_SIZE + 128];
    if (zone && zone[0]) snprintf(head, sizeof(head), "%s: zone '%s' (domains.id %lld): ", r->label, kc_pr(zone), id);
    else snprintf(head, sizeof(head), "%s: ", r->label);
    dns_diag_set_zone(zone && zone[0] ? zone : NULL, r->only ? r->only->name : NULL);     /* JSON mode: what the message is about */
    switch (level) {
    case 'E': kc_error(&r->t, code, "%s%s\n", head, kc_pr(text)); break;
    case 'W': kc_warning(&r->t, code, "%s%s\n", head, kc_pr(text)); break;
    case 'I': kc_info(&r->t, code, "%s%s\n", head, kc_pr(text)); break;
    case 'O': kc_ok(&r->t, "%s%s\n", head, kc_pr(text)); break;
    default: kc_detail(&r->t, "%s\n", kc_pr(text)); break;
    }
}

KARIDNS_TOOL_FN void kc_db_sayf(kc_dbrun_t *r, char level, dns_diag_code_t code, const char *fmt, ...) __attribute__((format(printf, 4, 5)));
KARIDNS_TOOL_FN void kc_db_sayf(kc_dbrun_t *r, char level, dns_diag_code_t code, const char *fmt, ...) {
    char msg[1200];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    kc_db_say(r, level, code, r->zone, r->zid, msg);
}

/* JSON mode: the zones[] entry of the zone whose findings were read since its Z line */
KARIDNS_TOOL_FN void kc_db_zone_flush(kc_dbrun_t *r) {
    if (!r->zopen) return;
    r->zopen = false;
    dns_diag_zone_result(r->zone, r->only ? r->only->name : NULL, NULL, "database", r->zmark);
}

KARIDNS_TOOL_FN const view_config_t *kc_find_view(const server_config_t *cfg, const char *name) {
    for (const view_config_t *v = cfg->views; v; v = v->next)
        if (v->name && strcasecmp(v->name, name) == 0) return v;
    return NULL;
}

/* is the view listed for the zone: through the shared source of the database, or because the view has its own source */
KARIDNS_TOOL_FN bool kc_db_view_gets(const kc_member_t *m, char **maps, int nmaps) {
    if (!m->shared) return true;                   /* a view's own database ignores karidns_domain_views */
    if (nmaps == 1 && strcmp(maps[0], "*") == 0) return true;
    for (int i = 0; i < nmaps; i++)
        if (m->v->name && strcasecmp(m->v->name, maps[i]) == 0) return true;
    return false;
}

/* A Z line: Z <zone> <id> <kind> <view>... */
KARIDNS_TOOL_FN void kc_db_zone(kc_dbrun_t *r, char **f, int n) {
    char name[DNS_NAME_TEXT_SIZE + 4], *maps[CHK_MAX_FIELDS];
    char mapbuf[CHK_MAX_FIELDS][270];
    int nmaps = 0;
    kc_db_zone_flush(r);
    r->zones++;
    if (chk_unescape(f[1], strlen(f[1]), name, sizeof(name)) == (size_t)-1) {
        r->zone[0] = '\0';
        r->zid = 0;
        r->vis = !r->only;
        kc_db_say(r, 'E', DC_DB_PROTOCOL_ZONE, "", 0, "the loader sent a zone line that does not decode");
        return;
    }
    snprintf(r->zone, sizeof(r->zone), "%s", name);
    r->zid = strtoll(f[2], NULL, 10);
    for (int i = 4; i < n && nmaps < CHK_MAX_FIELDS; i++) {
        if (chk_unescape(f[i], strlen(f[i]), mapbuf[nmaps], sizeof(mapbuf[nmaps])) == (size_t)-1) continue;
        maps[nmaps] = mapbuf[nmaps];
        nmaps++;
    }
    if (nmaps == 0) {
        snprintf(mapbuf[0], sizeof(mapbuf[0]), "*");
        maps[0] = mapbuf[0];
        nmaps = 1;
    }
    bool any_shared = false, served_shared = false;
    bool in_only = false;
    const kc_member_t *served[64];
    size_t nserved = 0;
    for (size_t i = 0; i < r->src->nmem; i++) {
        const kc_member_t *m = &r->src->mem[i];
        if (m->shared) any_shared = true;
        if (!kc_db_view_gets(m, maps, nmaps)) continue;
        if (m->shared) served_shared = true;
        if (m->v == r->only) in_only = true;
        if (nserved < sizeof(served) / sizeof(served[0])) served[nserved++] = m;
    }
    r->vis = !r->only || in_only;
    if (r->vis) {                                   // JSON mode: the findings up to the next Z line belong to this zone
        r->zopen = true;
        r->zmark = dns_diag_mark();
    }
    bool valid = strcmp(f[3], "invalid") != 0;
    const bool producer = strcmp(f[3], "producer") == 0;                     /* 0.8 A10: a catalog zone made from the database */
    if (!r->vis || !valid) return;
    /* karidns_domain_views: rows that name a view this server does not have, or one that does not read this database through the shared
     * source, are ignored by the server (it logs them); a zone that only such rows map is served by no view (design 7.1) */
    if (any_shared && !(nmaps == 1 && strcmp(maps[0], "*") == 0)) {
        for (int i = 0; i < nmaps; i++) {
            const view_config_t *v = kc_find_view(r->cfg, maps[i]);
            bool shared_member = false;
            for (size_t k = 0; k < r->src->nmem; k++)
                if (r->src->mem[k].shared && r->src->mem[k].v == v) shared_member = true;
            if (!v)
                kc_db_sayf(r, 'W', DC_DB_VIEW_UNDEFINED, "karidns_domain_views names the view '%s', which is not defined in the configuration; the row is ignored", kc_pr(maps[i]));
            else if (!shared_member)
                kc_db_sayf(r, 'W', DC_DB_VIEW_NOT_SHARED, "karidns_domain_views names the view '%s', which does not read this database through the shared source "
                                   "(database none, or a database-file / database-schema of its own); the row is ignored", kc_pr(maps[i]));
        }
        if (!served_shared)
            kc_db_sayf(r, 'W', DC_DB_VIEW_UNSERVED, "karidns_domain_views maps the zone only to views that do not read it, so no view serves the zone");
    }
    /* D-PRIO / D-PROG: a zone of karidns.conf with the same name hides the database zone in that view (design 4.5) */
    for (size_t i = 0; i < nserved; i++) {
        if (r->only && served[i]->v != r->only) continue;                    /* karicheck db VIEW: the views of the other zones are not asked about */
        const zone_config_t *zc = view_find_zone_config(served[i]->v, name);
        if (!zc) zc = view_find_in_view(served[i]->v, name);   /* a zone shared with an earlier view (in-view) hides it as well */
        if (!zc) continue;
        const char *vn = served[i]->v->name ? served[i]->v->name : "";
        if (producer && zc->is_catalog) {                                    /* 0.8 A10: the catalog is made from the database and consumed from a primary: the members would clash (RFC 9432 5.2) */
            kc_db_sayf(r, 'E', DC_DB_CATALOG_CONSUMED, "%s consumes this zone as a catalog (catalog-zones) and the database produces it: a server cannot do both, the members of the two would clash (RFC 9432 5.2)",
                       kc_vdesc(vn));
            continue;
        }
        if (zc->type && (strcasecmp(zc->type, "program") == 0 || strcasecmp(zc->type, "forward") == 0))
            kc_db_sayf(r, 'W', DC_DB_ZONE_SHADOWED_PROGRAM, "D-PROG: %s has a zone of type %s with this name in the configuration; it hides the database zone", kc_vdesc(vn),
                       zc->type);
        else
            kc_db_sayf(r, 'W', DC_DB_ZONE_SHADOWED, "D-PRIO: %s has a zone with this name in the configuration%s%s%s; it hides the database zone", kc_vdesc(vn),
                       zc->file ? " (file '" : "", zc->file ? kc_pr(zc->file) : "", zc->file ? "')" : "");
    }
}

/* is the address / prefix entry e (not negated) inside the address entries of acl-ceiling?  First match decides, as at run time. */
KARIDNS_TOOL_FN bool kc_ceiling_covers(const database_config_t *db, const cidr_entry_t *e) {
    for (int i = 0; i < db->acl_ceiling_count; i++) {
        const cidr_entry_t *c = &db->acl_ceiling_parsed[i].cidr;
        if (!c->valid) continue;
        bool covers;
        if (c->is_any) {
            covers = true;
        } else if (e->is_any || c->family != e->family || c->prefix > e->prefix) {
            covers = false;
        } else {
            covers = true;
            for (int b = 0; b < 16 && covers; b++)
                if ((e->addr[b] & c->mask[b]) != c->addr[b]) covers = false;
        }
        if (covers) return !db->acl_ceiling_parsed[i].is_deny;
    }
    return false;
}

KARIDNS_TOOL_FN void kc_db_acl_list(kc_dbrun_t *r, const char *what, char *const *entries, int count, bool keys_too) {
    const database_config_t *db = &r->cfg->database;
    for (int i = 0; i < count; i++) {
        bool deny;
        if (!entries[i] || !entries[i][0]) continue;
        const char *const e = acl_rule_split(entries[i], &deny);
        if (deny) continue;
        cidr_entry_t ce;
        if (cidr_entry_parse(&ce, e)) {
            if (!kc_ceiling_covers(db, &ce))
                kc_db_sayf(r, 'W', DC_DB_SETTINGS_CEILING_ENTRY, "%s entry '%s' is outside acl-ceiling; a client there is refused", what, kc_pr(entries[i]));
        } else if (keys_too) {
            bool listed = false;
            for (int k = 0; k < db->acl_ceiling_keys_count; k++)
                if (db->acl_ceiling_keys[k] && strcasecmp(db->acl_ceiling_keys[k], e) == 0) listed = true;
            if (!listed)
                kc_db_sayf(r, 'W', DC_DB_SETTINGS_CEILING_KEY, "%s key '%s' is not listed in acl-ceiling; a client that uses it is refused unless its address is inside the ceiling", what, kc_pr(e));
        }
    }
}

KARIDNS_TOOL_FN void kc_db_ceiling(kc_dbrun_t *r, const zone_ext_t *x) {
    const database_config_t *db = &r->cfg->database;
    if (db->acl_ceiling_count == 0 && db->acl_ceiling_keys_count == 0) {
        if (x->allow_transfer_count > 0 || x->tsig_keys_count > 0 || x->allow_update_count > 0 || x->ecs_trusted_resolvers_count > 0)
            kc_db_sayf(r, 'W', DC_DB_SETTINGS_CEILING_MISSING, "the settings have allow-transfer / allow-update / ecs-trusted-resolvers entries, but acl-ceiling is not configured; "
                               "the ACLs of a database zone refuse every client without it");
        return;
    }
    kc_db_acl_list(r, "allow-transfer", x->allow_transfer, x->allow_transfer_count, false);
    for (int i = 0; i < x->tsig_keys_count; i++) {
        bool listed = false;
        for (int k = 0; k < db->acl_ceiling_keys_count; k++)
            if (x->tsig_keys[i] && db->acl_ceiling_keys[k] && strcasecmp(db->acl_ceiling_keys[k], x->tsig_keys[i]) == 0) listed = true;
        if (!listed)
            kc_db_sayf(r, 'W', DC_DB_SETTINGS_CEILING_KEY, "allow-transfer key '%s' is not listed in acl-ceiling; a client that uses it is refused unless its address is inside the ceiling",
                       kc_pr(x->tsig_keys[i] ? x->tsig_keys[i] : ""));
    }
    kc_db_acl_list(r, "allow-update", x->allow_update, x->allow_update_count, true);
    kc_db_acl_list(r, "ecs-trusted-resolvers", x->ecs_trusted_resolvers, x->ecs_trusted_resolvers_count, false);
}

/* db_settings_parse() prints the parser's own "[ERROR] zone 'settings.': ..." lines on stderr.  Here they would be lines about no zone, so the
 * parse runs with stderr on /dev/null; when it fails, it is repeated once with stderr on a temporary file to learn the parser's reason
 * (the `err` text is often only "syntax error or invalid value"), which then goes into our message.  false: no second run. */
static bool kc_settings_capture = true;

KARIDNS_TOOL_FN zone_ext_shared_t *kc_parse_settings(const char *text, size_t len, char *err, size_t errlen) {
    bool was_suspended = dns_diag_suspend_json(true);       /* the parser prints to the redirected stderr, also in JSON mode */
    static int devnull = -2;
    if (devnull == -2) devnull = open("/dev/null", O_WRONLY);
    fflush(stderr);
    int saved = dup(2);
    if (devnull >= 0 && saved >= 0) dup2(devnull, 2);
    zone_ext_shared_t *sh = db_settings_parse(text, len, err, errlen);
    fflush(stderr);
    if (saved >= 0) {
        dup2(saved, 2);
        close(saved);
    }
    if (!sh && kc_settings_capture) {
        FILE *tf = tmpfile();
        saved = dup(2);
        if (tf && saved >= 0) {
            char e2[200], line[300];
            dup2(fileno(tf), 2);
            zone_ext_shared_t *x2 = db_settings_parse(text, len, e2, sizeof(e2));
            fflush(stderr);
            dup2(saved, 2);
            if (x2) zone_ext_shared_unref(x2);
            rewind(tf);
            if (fgets(line, sizeof(line), tf)) {
                size_t n = strcspn(line, "\r\n");
                line[n] = '\0';
                const char *p = strncmp(line, "[ERROR] ", 8) == 0 ? line + 8 : line;
                if (*p) snprintf(err, errlen, "%s", p);
            }
        }
        if (saved >= 0) close(saved);
        if (tf) fclose(tf);
    }
    dns_diag_suspend_json(was_suspended);
    return sh;
}

/* An S line: S <zone> <id> <settings text> <profile> <profile text>.  The Backend parses the profile text alone, the zone text alone, and the
 * profile text followed by a line feed and the zone text, in restricted mode (design 7.3). */
KARIDNS_TOOL_FN void kc_db_settings(kc_dbrun_t *r, char **f) {
    if (!r->vis) return;
    size_t zl = strlen(f[3]), pl = strlen(f[5]);
    char *zt = malloc(zl + 1), *pt = malloc(pl + 1), *both = malloc(zl + pl + 2);
    if (!zt || !pt || !both) {
        kc_db_say(r, 'E', DC_INTERNAL_OOM, r->zone, r->zid, "out of memory");
        goto out;
    }
    size_t zn = chk_unescape(f[3], zl, zt, zl + 1), pn = chk_unescape(f[5], pl, pt, pl + 1);
    if (zn == (size_t)-1 || pn == (size_t)-1) {
        kc_db_say(r, 'E', DC_DB_PROTOCOL_SETTINGS, r->zone, r->zid, "the loader sent a settings line that does not decode");
        goto out;
    }
    char pname[300];
    if (chk_unescape(f[4], strlen(f[4]), pname, sizeof(pname)) == (size_t)-1) pname[0] = '\0';
    char err[200];
    zone_ext_shared_t *sh;
    if (pn > 0) {
        sh = kc_parse_settings(pt, pn, err, sizeof(err));
        if (!sh) {
            kc_db_sayf(r, 'E', DC_DB_SETTINGS_PROFILE, "the settings text of the profile '%s' does not parse in restricted mode: %s", kc_pr(pname), kc_pr(err));
            goto out;
        }
        zone_ext_shared_unref(sh);
    }
    if (zn > 0) {
        sh = kc_parse_settings(zt, zn, err, sizeof(err));
        if (!sh) {
            kc_db_sayf(r, 'E', DC_DB_SETTINGS_ZONE, "the settings from domainmetadata do not parse in restricted mode: %s", kc_pr(err));
            goto out;
        }
        zone_ext_shared_unref(sh);
    }
    size_t bn = 0;
    if (pn > 0) {
        memcpy(both, pt, pn);
        bn = pn;
    }
    if (pn > 0 && zn > 0) both[bn++] = '\n';
    if (zn > 0) {
        memcpy(both + bn, zt, zn);
        bn += zn;
    }
    sh = kc_parse_settings(both, bn, err, sizeof(err));
    if (!sh) {
        kc_db_sayf(r, 'E', DC_DB_SETTINGS_COMBINED, "the settings of the profile '%s' and of the zone together do not parse in restricted mode: %s", kc_pr(pname), kc_pr(err));
        goto out;
    }
    const char *missing = db_settings_missing_key(&sh->ext, r->cfg);
    if (missing)
        kc_db_sayf(r, 'E', DC_DB_SETTINGS_KEY_UNDEFINED, "the settings name the TSIG key '%s', which is not defined in the configuration (key \"%s\" { ... };); the server refuses the zone",
                   kc_pr(missing), kc_pr(missing));
    const char *const no_tls = db_settings_missing_tls(&sh->ext, r->cfg);
    if (no_tls) kc_db_sayf(r, 'E', DC_DB_SETTINGS_TLS_UNDEFINED, DB_SETTINGS_TLS_MISSING "; the server refuses the zone", kc_pr(no_tls));
    if (db_settings_transfer_open(&sh->ext, r->cfg)) kc_db_sayf(r, 'W', DC_DB_SETTINGS_TRANSFER_TLS_OPEN, "%s", DB_SETTINGS_TRANSFER_OPEN);
    kc_db_ceiling(r, &sh->ext);
    zone_ext_shared_unref(sh);
out:
    free(zt);
    free(pt);
    free(both);
}

/* One line of the loader */
KARIDNS_TOOL_FN void kc_db_line(kc_dbrun_t *r, char *line) {
    char *f[CHK_MAX_FIELDS], shown[160];
    size_t sk = 0;
    for (; line[sk] && sk < sizeof(shown) - 1; sk++)                 // what to print if this is not a line of the protocol
        shown[sk] = line[sk] == '\t' ? ' ' : ((unsigned char)line[sk] >= 0x20 && (unsigned char)line[sk] < 0x7F) ? line[sk] : '?';
    shown[sk] = '\0';
    int n = chk_split(line, f, CHK_MAX_FIELDS);
    char tag = n > 0 && f[0][0] && !f[0][1] ? f[0][0] : 0;
    bool proto = (tag && strchr("EWIOD", tag) && (n == 4 || n == 5)) || (tag == 'Z' && n >= 5) || (tag == 'S' && n == 6) || (tag == 'R' && n == 4) || (tag == 'M' && n == 3);
    if (!proto) {
        r->nraw_all++;
        if (r->nraw < 3) {
            snprintf(r->raw[r->nraw++], sizeof(r->raw[0]), "%s", shown);
        }
        return;
    }
    if (tag == 'Z') {
        kc_db_zone(r, f, n);
        return;
    }
    if (tag == 'S') {
        kc_db_settings(r, f);
        return;
    }
    if (tag == 'M') {
        r->have_m = true;
        r->m_zones = strtoull(f[1], NULL, 10);
        r->m_records = strtoull(f[2], NULL, 10);
        return;
    }
    if (tag == 'R') {
        r->have_r = true;
        r->r_errors = (unsigned)strtoul(f[2], NULL, 10);
        return;
    }
    char zone[DNS_NAME_TEXT_SIZE + 4], text[4 * CHK_TEXT_MAX + 16];
    if (chk_unescape(f[1], strlen(f[1]), zone, sizeof(zone)) == (size_t)-1 || chk_unescape(f[3], strlen(f[3]), text, sizeof(text)) == (size_t)-1) {
        r->nraw_all++;
        return;
    }
    long long id = strtoll(f[2], NULL, 10);
    if (zone[0] && r->only && !(r->vis && strcmp(zone, r->zone) == 0)) return;          /* a zone of another view */
    /* the optional fifth field is the code the loader got from the zone checks; a finding without one is a db.finding */
    dns_diag_code_t code = n == 5 ? dns_diag_code_find(f[4]) : DC_NONE;
    kc_db_say(r, tag, code == DC_NONE ? DC_DB_FINDING : code, zone, id, text);
}

/* The user the loader of karidns runs as (design 1.2): when root runs karicheck, loader-user / loader-group; else the caller. */
KARIDNS_TOOL_FN bool kc_db_identity(const database_config_t *db, uid_t *uid, gid_t *gid, bool *drop, char *who, size_t whocap) {
    *drop = false;
    if (geteuid() != 0) {
        struct passwd *pw = getpwuid(geteuid());
        snprintf(who, whocap, "the rights of the user %s (uid %u)", pw ? pw->pw_name : "?", (unsigned)geteuid());
        struct passwd *lu = db->loader_user ? getpwnam(db->loader_user) : NULL;
        if (lu && lu->pw_uid != geteuid()) {
            size_t l = strlen(who);
            snprintf(who + l, whocap - l, "; loader-user is '%s', so what the files allow can differ (run karicheck as root or as that user)", kc_pr(db->loader_user));
        }
        return true;
    }
    if (!db->loader_user) {
        dns_diag(DIAG_ERROR, DC_DB_IDENTITY_NO_LOADER_USER, NULL, 0, "karicheck is run by root, but options { database { loader-user } } is not set: karidns does not run the loader as root, "
                        "so there are no rights to check with; run karicheck as the user of the loader, or set loader-user\n");
        return false;
    }
    char id_err[256];
    if (identity_names_root(db->loader_user, db->loader_group, id_err, sizeof(id_err))) {   /* P4: never drop "to" root */
        dns_diag(DIAG_ERROR, DC_DB_IDENTITY_ROOT, NULL, 0, "database loader-user / loader-group: %s; karidns refuses to start, and karicheck does not run the loader as root\n", id_err);
        return false;
    }
    struct passwd *pw = getpwnam(db->loader_user);
    if (!pw) {
        dns_diag(DIAG_ERROR, DC_DB_IDENTITY_USER, NULL, 0, "database loader-user '%s' does not exist\n", kc_pr(db->loader_user));
        return false;
    }
    *uid = pw->pw_uid;
    *gid = pw->pw_gid;
    if (db->loader_group) {
        struct group *gr = getgrnam(db->loader_group);
        if (!gr) {
            dns_diag(DIAG_ERROR, DC_DB_IDENTITY_GROUP, NULL, 0, "database loader-group '%s' does not exist\n", kc_pr(db->loader_group));
            return false;
        }
        *gid = gr->gr_gid;
    }
    *drop = true;
    snprintf(who, whocap, "the rights of loader-user '%s'%s%s (karicheck was run by root and drops to it, as karidns does for the loader)",
             kc_pr(db->loader_user), db->loader_group ? " / loader-group " : "", db->loader_group ? kc_pr(db->loader_group) : "");
    return true;
}

/* what the loaders counted, summed over the sources (the M lines): the memory the database needs is computed from it */
typedef struct { uint64_t zones, records; size_t sources; } kc_msum_t;

/* Run the loader for one source.  Returns 0, or 1 when something was wrong (also: it could not be run). */
KARIDNS_TOOL_FN int kc_db_run_source(const server_config_t *cfg, const kc_dbsrc_t *src, const view_config_t *only, bool sqlite, unsigned *zones_out,
                                     int *errors_out, int *warnings_out, kc_msum_t *msum) {
    const database_config_t *db = &cfg->database;
    char label[1200], who[400];
    if (sqlite) snprintf(label, sizeof(label), "Database file '%s'", kc_pr(src->source));
    else if (src->source) snprintf(label, sizeof(label), "Database schema '%s'", kc_pr(src->source));
    else snprintf(label, sizeof(label), "Database (default schema)");
    uid_t uid = 0;
    gid_t gid = 0;
    bool drop = false;
    if (!kc_db_identity(db, &uid, &gid, &drop, who, sizeof(who))) return 1;
    char names[600] = "";
    for (size_t i = 0; i < src->nmem; i++) {
        size_t l = strlen(names);
        snprintf(names + l, sizeof(names) - l, "%s%s", i ? ", " : "", kc_pr(src->mem[i].v->name ? src->mem[i].v->name : ""));
    }
    if (src->nmem == 1 && src->mem[0].v->name && strcmp(src->mem[0].v->name, "__default__") == 0)
        dns_diag(DIAG_INFO, DC_DB_CHECKING, NULL, 0, "Checking %s (the default view) with %s\n", label, who);
    else
        dns_diag(DIAG_INFO, DC_DB_CHECKING, NULL, 0, "Checking %s (view%s %s) with %s\n", label, src->nmem > 1 ? "s" : "", names, who);
    fflush(stdout);

    /* the arguments: the source, and what the configuration says about the load */
    const char *argv[1100];
    char num[4][40];
    int a = 0;
    const char *lp = db_loader_path(cfg);
    argv[a++] = "karidns-dbloader";
    argv[a++] = "--check";
    argv[a++] = "--driver";
    argv[a++] = db->driver;
    if (sqlite) {
        argv[a++] = "--database-file";
        argv[a++] = src->source;
    } else {
        argv[a++] = "--conninfo-file";
        argv[a++] = db->conninfo_file;
        if (src->source) {
            argv[a++] = "--schema";
            argv[a++] = src->source;
        }
    }
    if (db->default_ttl) {
        snprintf(num[0], sizeof(num[0]), "%u", (unsigned)db->default_ttl);
        argv[a++] = "--default-ttl";
        argv[a++] = num[0];
    }
    if (db->max_zone_records) {
        snprintf(num[1], sizeof(num[1]), "%llu", (unsigned long long)db->max_zone_records);
        argv[a++] = "--max-zone-records";
        argv[a++] = num[1];
    }
    if (db->max_zone_bytes) {
        snprintf(num[2], sizeof(num[2]), "%llu", (unsigned long long)db->max_zone_bytes);
        argv[a++] = "--max-zone-bytes";
        argv[a++] = num[2];
    }
    if (db->auto_reload) argv[a++] = "--auto-reload";
    if (db->loader_state_file) {                        // D1a step 7: the loader checks that it can use the file (the directory it writes in, the file it reads)
        argv[a++] = "--state-file";
        argv[a++] = db->loader_state_file;
    }
    if (db->server_id) {
        argv[a++] = "--server-id";
        argv[a++] = db->server_id;
    }
    for (int i = 0; i < cfg->ecs_tag_count && i < 256; i++) {
        argv[a++] = "--ecs-tag";
        argv[a++] = cfg->ecs_tags[i].tag;
    }
    for (int i = 0; i < cfg->location_tag_count && i < 256; i++) {
        argv[a++] = "--location-tag";
        argv[a++] = cfg->location_tags[i].tag;
    }
    /* batch 7: the check-* severities of the configuration (a database zone is a primary zone; the first view that takes the source decides) */
    char zchecks[400];
    {
        zone_veff_t veff;
        zone_vopts_effective(cfg, NULL, src->nmem ? src->mem[0].v->name : NULL, &veff);
        if (zone_lint_policy_format(veff.chk, veff.chk[ZC_NAMES_PRIMARY], zchecks, sizeof(zchecks)) > 0) {
            argv[a++] = "--zone-checks";
            argv[a++] = zchecks;
        }
    }
    argv[a] = NULL;

    int fds[2];
    if (pipe(fds) != 0) {
        dns_diag(DIAG_ERROR, DC_IO_PIPE, NULL, 0, "%s: pipe: %s\n", label, strerror(errno));
        return 1;
    }
    pid_t pid = kc_loader_spawn(lp, argv, drop, uid, gid, fds[1], true);  /* the child: the loader's rights, nothing else */
    if (pid < 0) {
        dns_diag(DIAG_ERROR, DC_IO_FORK, NULL, 0, "%s: fork: %s\n", label, strerror(errno));
        close(fds[0]);
        close(fds[1]);
        return 1;
    }
    close(fds[1]);

    kc_dbrun_t r;
    memset(&r, 0, sizeof(r));
    r.cfg = cfg;
    r.src = src;
    r.only = only;
    r.label = label;
    r.vis = !only;
    char *buf = malloc(CHK_LINE_MAX + 2);
    size_t len = 0;
    bool skipping = false;
    if (!buf) {
        dns_diag(DIAG_ERROR, DC_INTERNAL_OOM, NULL, 0, "%s: out of memory\n", label);
        close(fds[0]);
        kill(pid, SIGKILL);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
        return 1;
    }
    char chunk[16384];
    for (;;) {
        ssize_t got = read(fds[0], chunk, sizeof(chunk));
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        for (ssize_t i = 0; i < got; i++) {
            char ch = chunk[i];
            if (ch == '\n') {
                if (!skipping) {
                    buf[len] = '\0';
                    if (strlen(buf) == len) kc_db_line(&r, buf);
                    else r.nraw_all++;                              /* a NUL inside a line */
                }
                len = 0;
                skipping = false;
            } else if (!skipping) {
                if (len >= CHK_LINE_MAX) {
                    skipping = true;
                    r.overlong = true;
                    len = 0;
                } else {
                    buf[len++] = ch;
                }
            }
        }
    }
    close(fds[0]);
    if (len > 0 && !skipping) {                                         /* a last line without its line feed */
        buf[len] = '\0';
        kc_db_line(&r, buf);
    }
    free(buf);
    kc_db_zone_flush(&r);
    dns_diag_set_zone(NULL, NULL);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    int rc = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + (WIFSIGNALED(st) ? WTERMSIG(st) : 0);
    if (r.overlong) kc_error(&r.t, DC_DB_LOADER_LINE_TOO_LONG, "%s: the loader wrote a line longer than %d bytes; it was skipped\n", label, CHK_LINE_MAX);
    if (rc >= 2 || !r.have_r) {
        /* it did not finish its job (usage, cannot run, database error, killed): whatever it said that was not a finding is the reason */
        if (r.t.errors == 0 || r.nraw > 0) {
            char why[500] = "";
            for (unsigned i = 0; i < r.nraw; i++) {
                size_t l = strlen(why);
                snprintf(why + l, sizeof(why) - l, "%s%s", i ? " / " : "", r.raw[i]);
            }
            kc_error(&r.t, DC_DB_LOADER_FAILED, "%s: the loader %s%s%s\n", label,
                     WIFSIGNALED(st) ? "was killed by a signal" : (rc == 127 ? "could not be executed" : rc == 4 ? "found the database busy or unreachable (try again)" :
                                                                          rc < 2 ? "ended without its final line" : "could not check the database"),
                     why[0] ? ": " : "", why);
        }
    } else if (r.nraw_all > 0) {
        kc_warning(&r.t, DC_DB_LOADER_PROTOCOL, "%s: the loader printed %u line(s) that are not part of its protocol (first: %s)\n", label, r.nraw_all, r.nraw ? r.raw[0] : "?");
    }
    dns_diag_plain(stdout, "[RESULT] %s: %u zone(s) read, %d error(s), %d warning(s)\n", label, r.zones, r.t.errors, r.t.warnings);
    if (r.t.errors > 0) dns_diag_plain(stderr, "[FAIL] %s has errors.\n", label);
    else dns_diag_plain(stdout, "[OK] %s is valid.\n", label);
    *zones_out += r.zones;
    if (r.have_m && r.have_r && rc < 2) {
        msum->zones += r.m_zones;
        msum->records += r.m_records;
        msum->sources++;
    }
    *errors_out += r.t.errors;
    *warnings_out += r.t.warnings;
    return r.t.errors > 0 ? 1 : 0;
}

/* 0.7 P-F: what the databases need in memory (dns_mem_advice.c, the same figures and rules as the server's syslog lines and `karictl dbstatus`), from the
 * zones and records the loaders counted; the whole configuration counts, so it is said once, not for every source.  The tool does not know how the zones
 * are asked for, so what it says about memory-limit is the share of zones that fit and the recommendation, as the server says it at its start. */
/* 0.7 S6 (store design 3.6): when the store is on ZFS (the images are read with pread() and the ARC is their cache), the Backend's heap, vfs.zfs.arc.max, the loader and about a
 * gigabyte for the system have to fit in RAM together.  Said as an information line (a sum that is over RAM says so in its text); the server cannot read these values in its sandbox. */
/* 0.7.x: will the server put the database zones in the zone store?  As the server decides it (db_store_wanted(), dns_config_parser.c): not with `store none` or
 * `zone-store none`; a directory that is named is used; the default one when its parent exists or karicheck runs as root (a start as root makes it, audit L12) and KARIDNS_NO_DEFAULT_STORE is not 1 (the tests).  The default
 * memory-limit comes with the store only. */
KARIDNS_TOOL_FN bool kc_db_uses_store(const server_config_t *cfg) {
    return db_uses_store(cfg) && db_store_wanted(cfg);
}

/* is the store directory the server will use (db_store_dir_cfg(): database { store }, else options { zone-store }, else the default) on ZFS? */
KARIDNS_TOOL_FN bool kc_db_store_on_zfs(const server_config_t *cfg) {
#if defined(__FreeBSD__)
    const char *dir = db_store_dir_cfg(cfg, NULL, NULL);
    if (!dir) return false;
    char path[KARIDNS_DB_PATH_MAX + 1];
    snprintf(path, sizeof(path), "%s", dir);
    struct statfs sfs;
    bool have = false;
    for (;;) {                                  /* (the directory may not be made yet: its nearest parent is on the same file system) */
        if (statfs(path, &sfs) == 0) { have = true; break; }
        if (strcmp(path, "/") == 0 || strcmp(path, ".") == 0) break;
        char *sl = strrchr(path, '/');
        if (!sl) snprintf(path, sizeof(path), ".");         /* (as parent_of() in dns_db_store.c: "." without a slash, "/" for a name in the root) */
        else if (sl == path) path[1] = '\0';
        else *sl = '\0';
    }
    return have && strcmp(sfs.f_fstypename, "zfs") == 0;
#else
    (void)cfg;
    return false;
#endif
}

KARIDNS_TOOL_FN void kc_db_zfs_memory(const server_config_t *cfg, const ma_est_t *e) {
#if defined(__FreeBSD__)
    if (!kc_db_uses_store(cfg) || cfg->database.store_mode == 1) return;     /* (no store; `store-mode map` keeps the images in the page cache: not what this sums) */
    if (!kc_db_store_on_zfs(cfg)) return;
    uint64_t arc = 0;
    size_t l = sizeof(arc);
    if (sysctlbyname("vfs.zfs.arc.max", &arc, &l, NULL, 0) != 0 || (l != 4 && l != 8)) return;
    const uint64_t ram = ma_host_ram();
    ma_arc_t a;
    ma_arc_sum(e->limit ? e->backend_limit : e->backend_all, arc, e->limit ? e->loader_limit : e->loader_all, ram, &a);
    char t[640];
    ma_text_arc(t, sizeof(t), &a);
    dns_diag(DIAG_INFO, DC_DB_MEMORY_ESTIMATE, NULL, 0, "%s\n", t);
#else
    (void)cfg;
    (void)e;
#endif
}

KARIDNS_TOOL_FN void kc_db_memory(const server_config_t *cfg, const kc_msum_t *ms, int *total_err, int *total_warn, int *bad) {
    const database_config_t *db = &cfg->database;
    ma_in_t in;
    memset(&in, 0, sizeof(in));
    in.zones = ms->zones;
    in.have_records = true;
    in.records = ms->records;
    in.ram = ma_host_ram();                             /* (0.7.x: an unset memory-limit is the default from the RAM of the host the server runs on; this one is assumed to be it) */
    ma_limit_t lim;
    ma_limit_resolve(db->memory_limit, db->memory_limit_unlimited, db->memory_limit_auto, db->memory_limit_pct, kc_db_uses_store(cfg), in.ram, &lim);
    in.limit = lim.limit;
    in.limit_default = lim.is_default;
    in.limit_auto = lim.is_auto;
    in.limit_pct = lim.pct;
    {                                                   /* (the default, `auto`, `<N>%`: what the server computes from the RAM, here from this host's) */
        char d[400];
        if (ma_text_limit(d, sizeof(d), &lim, in.ram) > 0) dns_diag(DIAG_INFO, DC_DB_MEMORY_ESTIMATE, NULL, 0, "%s (the RAM of this host)\n", d);
    }
    in.fetch_conc = db->fetch_concurrency ? db->fetch_concurrency : (db->loader_threads ? db->loader_threads : 1) * KARIDNS_DB_FETCH_CONC_PER_THREAD;
    if (kc_db_uses_store(cfg)) in.store_mode = db->store_mode == 1 ? MA_STORE_MAP : db->store_mode == 2 ? MA_STORE_COPY : kc_db_store_on_zfs(cfg) ? MA_STORE_COPY : MA_STORE_MAP;      /* (0.7 D6: the store is the directory; the loader keeps no table) */
    ma_est_t e;
    ma_estimate(&in, &e);
    char t[1400];
    ma_text_estimate(t, sizeof(t), &e);
    dns_diag(DIAG_INFO, DC_DB_MEMORY_ESTIMATE, NULL, 0, "%s\n", t);
    kc_db_zfs_memory(cfg, &e);
    if (ma_text_ram(t, sizeof(t), &e) > 0) {             /* audit L18: the store's pages that the queries read do not fit in the RAM of this host */
        dns_diag(DIAG_WARNING, DC_DB_MEMORY_RAM_SMALL, NULL, 0, "%s\n", t);
        (*total_warn)++;
    }
    if (ma_text_advice(t, sizeof(t), &e) == 0) return;
    if (e.level == MA_LEVEL_ERROR) {
        dns_diag(DIAG_ERROR, DC_DB_MEMORY_LIMIT_TINY, NULL, 0, "%s\n", t);
        (*total_err)++;
        (*bad)++;
    } else if (e.level == MA_LEVEL_WARNING) {
        dns_diag(DIAG_WARNING, DC_DB_MEMORY_LIMIT_LOW, NULL, 0, "%s\n", t);
        (*total_warn)++;
    } else {
        dns_diag(DIAG_NOTE, DC_DB_MEMORY_LIMIT_BELOW_ALL, NULL, 0, "%s\n", t);
    }
}

/* what to do without a loader: it comes with the server, which is FreeBSD-only (karidns-tools on Linux has karicheck without it) */
#if defined(__FreeBSD__)
#define KC_NO_LOADER_HINT "install the karidns-sqlite3, karidns-postgresql or karidns-db package, or set loader-path"
#else
#define KC_NO_LOADER_HINT "it is part of the DNS server, which runs on FreeBSD only: run karicheck db there"
#endif

/* karicheck db [view] [config_path] */
KARIDNS_TOOL_FN int kc_db_main(const char *config_path, const char *view_arg) {
    setvbuf(stdout, NULL, _IOLBF, 0);                   // the lines of stdout and stderr come out in the order they were written even in a pipe
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    dns_diag_set_file(config_path);
    dns_diag(DIAG_INFO, DC_CONF_LOADING, config_path, 0, "Loading config %s...\n", config_path);
    bool failed = false;
    char *buf = read_file_or_die(config_path, &failed);
    if (failed || !buf) return 1;
    aml_init_interfaces();                               /* (as check_config(): without them listen-on selects no address, and localhost / localnets nobody) */
    if (parse_named_conf_ext(buf, config_path, &cfg) != 0) {
        dns_diag(DIAG_ERROR, DC_CONF_PARSE_FAILED, config_path, 0, "Syntax error in config file: %s\n", config_path);
        free(buf);
        return 1;
    }
    free(buf);
    const database_config_t *db = &cfg.database;
    if (!db->enabled) {
        dns_diag(DIAG_ERROR, DC_DB_DISABLED, NULL, 0, "The configuration has no options { database { } } block; there is no database to check\n");
        return 1;
    }
    const char *lp = db_loader_path(&cfg);
    struct stat lst;
    if (stat(lp, &lst) != 0 && errno == ENOENT) {
        dns_diag(DIAG_ERROR, DC_DB_LOADER_MISSING, NULL, 0, "DB support is not installed: the database loader '%s' does not exist (this installation has no karidns-dbloader; "
                        KC_NO_LOADER_HINT ")\n", kc_pr(lp));
        return 1;
    }
    const view_config_t *only = NULL;
    if (view_arg) {
        only = kc_find_view(&cfg, view_arg);
        if (!only) {
            dns_diag(DIAG_ERROR, DC_DB_VIEW_NOT_FOUND, NULL, 0, "The view '%s' is not defined in %s\n", kc_pr(view_arg), config_path);
            return 1;
        }
        if (only->database_none) {
            dns_diag(DIAG_ERROR, DC_DB_VIEW_NONE, NULL, 0, "The view '%s' takes no zones from the database (database none)\n", kc_pr(view_arg));
            return 1;
        }
    }
    /* The rest of the database block (loader-user, the ownership of the loader, the mode of the files) is for `karicheck conf`: the loader
     * says what it cannot read, with the rights it runs with.  What this command needs: a loader that can be executed and has the driver. */
    {
        kc_tally_t ct = {0};
        if (!db->driver) kc_error(&ct, DC_CONF_DATABASE_NO_DRIVER, "options { database { } } has no driver\n");
        else if (!kc_check_loader_file(&ct, lp) || ct.errors > 0) {}                     /* ownership, mode and X_OK as karidns wants them: before the loader is run */
        else kc_check_loader_driver(&ct, db, lp, db->driver);                           /* run as the loader user (root drops to it, kc_loader_spawn()) */
        if (ct.errors > 0) return 1;
    }

    /* the databases the views read: the global source for the views without one of their own, and the own source of each other view */
    bool sqlite = db->driver && strcmp(db->driver, "sqlite3") == 0;
    kc_dbsrc_t *srcs = NULL;
    size_t nsrc = 0, csrc = 0;
    for (const view_config_t *v = cfg.views; v; v = v->next) {
        if (v->database_none) continue;
        const char *own = sqlite ? v->database_file : v->database_schema;
        const char *source = own ? own : (sqlite ? db->database_file : db->schema);
        if (sqlite && !source) continue;                                /* reported by karicheck conf */
        size_t k = 0;
        for (; k < nsrc; k++)
            if ((srcs[k].source == NULL) == (source == NULL) && (!source || strcmp(srcs[k].source, source) == 0)) break;
        if (k == nsrc) {
            if (nsrc == csrc) {
                csrc = csrc ? csrc * 2 : 8;
                kc_dbsrc_t *ns = realloc(srcs, csrc * sizeof(*ns));
                if (!ns) {
                    dns_diag(DIAG_ERROR, DC_INTERNAL_OOM, NULL, 0, "Out of memory\n");
                    free(srcs);
                    return 1;
                }
                srcs = ns;
            }
            memset(&srcs[nsrc], 0, sizeof(srcs[0]));
            srcs[nsrc++].source = source;
        }
        kc_dbsrc_t *s = &srcs[k];
        if (s->nmem == s->cmem) {
            s->cmem = s->cmem ? s->cmem * 2 : 4;
            kc_member_t *nm = realloc(s->mem, s->cmem * sizeof(*nm));
            if (!nm) {
                dns_diag(DIAG_ERROR, DC_INTERNAL_OOM, NULL, 0, "Out of memory\n");
                return 1;
            }
            s->mem = nm;
        }
        s->mem[s->nmem].v = v;
        s->mem[s->nmem].shared = own == NULL;
        s->nmem++;
    }
    int bad = 0, total_err = 0, total_warn = 0;
    unsigned total_zones = 0;
    size_t ran = 0;
    kc_msum_t msum = { 0, 0, 0 };
    for (size_t i = 0; i < nsrc; i++) {
        bool has_only = !only;
        for (size_t k = 0; k < srcs[i].nmem; k++)
            if (srcs[i].mem[k].v == only) has_only = true;
        if (!has_only) continue;
        ran++;
        if (kc_db_run_source(&cfg, &srcs[i], only, sqlite, &total_zones, &total_err, &total_warn, &msum) != 0) bad++;
    }
    if (ran == 0) {
        dns_diag(DIAG_ERROR, DC_DB_NOTHING, NULL, 0, "No view reads a database: nothing to check\n");
        bad++;
    }
    if (!only && ran > 0 && msum.sources == ran) kc_db_memory(&cfg, &msum, &total_err, &total_warn, &bad);
    dns_diag_counts(total_zones, 0);
    dns_diag(DIAG_INFO, DC_DB_SUMMARY, NULL, 0, "Checked %zu database%s (%u zone%s). Errors: %d, warnings: %d\n", ran, ran == 1 ? "" : "s", total_zones, total_zones == 1 ? "" : "s", total_err,
           total_warn);
    for (size_t i = 0; i < nsrc; i++) free(srcs[i].mem);
    free(srcs);
    return bad > 0 ? 1 : 0;
}

KARIDNS_TOOL_FN void print_usage(FILE *fp, const char *prog) {
    fprintf(fp, "Usage:\n");
    fprintf(fp, "  %s [-v | --version]\n", prog);
    fprintf(fp, "  %s conf [config_path]\n", prog);
    fprintf(fp, "  %s zones [check options] [config_path]\n", prog);
    fprintf(fp, "  %s zone [check options] <domain> [config_path]\n", prog);
    fprintf(fp, "  %s zone [check options] <domain> <zone_file_path>\n", prog);
    fprintf(fp, "  %s db [view] [config_path]\n", prog);
    fprintf(fp, "  %s zone [check options] <domain> -\n", prog);
    fprintf(fp, "  %s --json <command> ...\n", prog);
    fprintf(fp, "  %s [--json] -u <user> <command> ...\n", prog);
    fprintf(fp, "\n");
    fprintf(fp, "Check options (those of BIND's named-checkzone; before the domain; they replace the check-* options of the configuration):\n");
    fprintf(fp, "  -k fail|warn|ignore   host names (check-names)\n");
    fprintf(fp, "  -m fail|warn|ignore   MX records whose target is an address\n");
    fprintf(fp, "  -M fail|warn|ignore   MX records whose target is a CNAME\n");
    fprintf(fp, "  -n fail|warn|ignore   NS records whose target is an address\n");
    fprintf(fp, "  -r fail|warn|ignore   records that differ for DNSSEC but are the same for plain DNS\n");
    fprintf(fp, "  -S fail|warn|ignore   SRV records whose target is a CNAME\n");
    fprintf(fp, "  -T warn|ignore        SPF (type 99) records without the TXT record\n");
    fprintf(fp, "  -W warn|ignore        wildcards that are not the first label\n");
    fprintf(fp, "  -i full|full-sibling|local|local-sibling|none\n");
    fprintf(fp, "                        the addresses of NS, MX and SRV targets; full also asks the DNS\n");
    fprintf(fp, "  -l ttl                the highest TTL allowed, in seconds (0: any)\n");
    fprintf(fp, "  -q                    no output, only the exit status\n");
    fprintf(fp, "  --content-id          (zone) also print the content id of the zone: the same id is the same content, whatever the serial says.\n");
    fprintf(fp, "                        A zone file: of its data.  A zone of a configuration: of its data and its settings\n");
    fprintf(fp, "\n");
    fprintf(fp, "Run by root, zone <domain> <zone_file_path | -> reads the file as root and parses it as the user nobody (-u <user>: as that user;\n");
    fprintf(fp, "-u root keeps root).  The commands that read karidns.conf keep root unless -u names a user: karidns reads those files as root.\n");
    fprintf(fp, "\n");
    fprintf(fp, "zone <domain> - reads the zone text (BIND format, up to 64 MiB) from standard input.  --json, before the command, writes one JSON\n");
    fprintf(fp, "document on standard output instead of the text lines (docs/karicheck.md, JSON OUTPUT); the exit status is the same.\n");
    fprintf(fp, "\n");
    fprintf(fp, "db reads the PowerDNS tables of options { database { } } (read only, through karidns-dbloader --check) and checks the schema,\n");
    fprintf(fp, "every zone (as zone does), the settings texts, the views and the zones that karidns.conf defines with the same name.  Run by\n");
    fprintf(fp, "root it drops to loader-user / loader-group first; run by another user it checks with that user's rights.  Exit status 0: no\n");
    fprintf(fp, "error, 1: errors (or the check could not be run).  A single argument is a view unless it contains a '/' or ends in .conf.\n");
    fprintf(fp, "Examples:\n");
    fprintf(fp, "  %s zone -k fail -i local example.test db.example.test\n", prog);
    fprintf(fp, "  %s db\n", prog);
    fprintf(fp, "  %s db internal " KARIDNS_CONFDIR "/karidns.conf\n", prog);
}

#if defined(KARIDNS_COVERAGE_LINKAGE) && !defined(main)
/* Coverage builds: the tests #include this file with "#define main karicheck_main",
 * so the body below is named karicheck_main here as well; llvm-cov then merges the
 * counters of every binary that runs it (see karidns_tool_linkage.h). */
int karicheck_main(int argc, char **argv);
int main(int argc, char **argv) { return karicheck_main(argc, argv); }
#define main karicheck_main
#endif
/* A usage error: the usage text on stderr (and, for an option, what is wrong with it), or with --json one message of the document (nothing is printed on stderr).  Exit status 2. */
KARIDNS_TOOL_FN int kc_usage(const char *prog, dns_diag_code_t code, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
KARIDNS_TOOL_FN int kc_usage(const char *prog, dns_diag_code_t code, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    if (dns_diag_json_enabled()) {
        dns_vdiag(DIAG_ERROR, code, NULL, 0, fmt, ap);
    } else {
        print_usage(stderr, prog);
        if (code == DC_USAGE_OPTION) {
            fputs("\nkaricheck: ", stderr);
            vfprintf(stderr, fmt, ap);
            fputc('\n', stderr);
        }
    }
    va_end(ap);
    return 2;
}

/* The check options of `zone` and `zones` (argv[1]), as named-checkzone takes them: before the operands, one letter each, the letters can be joined
 * (-qk fail) and so can the value (-kfail), `--` ends them, the last one of a kind counts.  They are kept in g_kc_zopt and taken off: *argvp is then
 * the same command without them.  Returns 0, or 2 after a usage error. */
KARIDNS_TOOL_FN int kc_zone_options(int *argcp, char ***argvp) {
    static const kc_zone_opts_t none = KC_ZONE_OPTS_NONE;
    kc_zone_opts_t *o = &g_kc_zopt;
    *o = none;
    char **argv = *argvp;
    const int argc = *argcp;
    int i = 2;
    bool ended = false;
    for (; i < argc && !ended && argv[i][0] == '-' && argv[i][1]; i++) {
        if (strcmp(argv[i], "--") == 0) { ended = true; continue; }
        if (strcmp(argv[i], "--content-id") == 0) {
            if (strcmp(argv[1], "zone") != 0) return kc_usage(argv[0], DC_USAGE_OPTION, "--content-id is an option of zone");
            o->content_id = true;
            continue;
        }
        for (const char *p = argv[i] + 1; *p;) {
            const char opt = *p++;
            if (opt == 'q') { o->quiet = true; continue; }
            if (!strchr("kmMnrSTWil", opt)) return kc_usage(argv[0], DC_USAGE_OPTION, "unknown option '-%c' of %s", opt >= 0x21 && opt < 0x7f ? opt : '?', argv[1]);
            const char *v = *p ? p : i + 1 < argc ? argv[++i] : NULL;
            if (!v) return kc_usage(argv[0], DC_USAGE_OPTION, "-%c needs a value", opt);
            if (opt == 'l') {
                char *end;
                errno = 0;
                const long long n = strtoll(v, &end, 0);            /* (0x and 0 prefixes as in named-checkzone) */
                if (end == v || *end || errno || n < 0 || n > (long long)UINT32_MAX)
                    return kc_usage(argv[0], DC_USAGE_OPTION, "invalid argument to -l: '%.64s' (a number of seconds, 0 to 4294967295)", v);
                o->max_ttl_given = true;
                o->max_ttl = (uint32_t)n;
            } else if (opt == 'i') {
                static const char *const modes[] = { "full", "full-sibling", "local", "local-sibling", "none" };
                int m = 0;
                while (m < 5 && strcmp(v, modes[m]) != 0) m++;
                if (m == 5) return kc_usage(argv[0], DC_USAGE_OPTION, "invalid argument to -i: '%.64s' (full, full-sibling, local, local-sibling or none)", v);
                o->integrity = KI_FULL + m;
            } else {
                const bool no_fail = opt == 'T' || opt == 'W';
                uint8_t sev;
                if (strcmp(v, "fail") == 0 && !no_fail) sev = CHK_FAIL;
                else if (strcmp(v, "warn") == 0) sev = CHK_WARN;
                else if (strcmp(v, "ignore") == 0) sev = CHK_IGNORE;
                else return kc_usage(argv[0], DC_USAGE_OPTION, "invalid argument to -%c: '%.64s' (%swarn or ignore)", opt, v, no_fail ? "" : "fail, ");
                switch (opt) {
                case 'k': o->names = sev; break;
                case 'm': o->mx = sev; break;
                case 'M': o->mx_cname = sev; break;
                case 'n': o->ns = sev; break;
                case 'r': o->identical = sev; break;
                case 'S': o->srv_cname = sev; break;
                case 'T': o->spf = sev; break;
                default: o->wildcard = sev; break;
                }
            }
            break;
        }
    }
    for (int k = i; k < argc && !ended; k++)      /* (an option there would be read as a file name, or not at all) */
        if (argv[k][0] == '-' && argv[k][1]) return kc_usage(argv[0], DC_USAGE_OPTION, "'%.64s': the options of %s come before its other arguments", argv[k], argv[1]);
    if (o->quiet && dns_diag_json_enabled()) return kc_usage(argv[0], DC_USAGE_OPTION, "-q cannot be used with --json");
    if (o->quiet && o->content_id) return kc_usage(argv[0], DC_USAGE_OPTION, "-q cannot be used with --content-id");
    argv[i - 1] = argv[1];
    argv[i - 2] = argv[0];
    *argvp = argv + (i - 2);
    *argcp = argc - (i - 2);
    return 0;
}

/* -q: nothing is printed from here on (named-checkzone -q); false when /dev/null cannot be opened */
KARIDNS_TOOL_FN bool kc_be_quiet(void) {
    fflush(stdout);
    fflush(stderr);
    const int fd = open("/dev/null", O_WRONLY);
    if (fd < 0) return false;
    const bool ok = dup2(fd, 1) == 1 && dup2(fd, 2) == 2;
    if (fd > 2) close(fd);
    return ok;
}

/* The run, with argv as the user wrote it after a leading --json has been taken off */
KARIDNS_TOOL_FN int kc_run(int argc, char **argv) {
    if (argc < 2) return kc_usage(argv[0], DC_USAGE_COMMAND_MISSING, "no command given");

    /* -h / --help: the text goes to stdout and the exit status is 0 (as karictl and karidns-dbloader do); a usage error goes to stderr with 2 (1 is "problems found").
     * With --json stdout carries only the document, so -h and -v are commands that do not exist then. */
    if (!dns_diag_json_enabled() && (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0)) {
        print_usage(stdout, argv[0]);
        return 0;
    }

    if (!dns_diag_json_enabled() && (strcmp(argv[1], "-v") == 0 || strcmp(argv[1], "--version") == 0)) {
        printf("karicheck %s\n", KARIDNS_VERSION);
        return 0;
    }

    /* -u user (T4-L4): the user the parsers run as when root runs karicheck (g_kc_user) */
    if (strcmp(argv[1], "-u") == 0) {
        if (argc < 3 || !argv[2][0]) return kc_usage(argv[0], DC_USAGE_OPTION, "-u needs a user name");
        if (!getpwnam(argv[2])) return kc_usage(argv[0], DC_USAGE_OPTION, "-u: no user '%.64s'", argv[2]);
        g_kc_user = argv[2];
        argv[2] = argv[0];
        argv += 2;
        argc -= 2;
        if (argc < 2) return kc_usage(argv[0], DC_USAGE_COMMAND_MISSING, "no command given");
    }

    if (strcmp(argv[1], "zone") == 0 || strcmp(argv[1], "zones") == 0) {
        if (kc_zone_options(&argc, &argv) != 0) return 2;
        if (strcmp(argv[1], "zone") == 0 && argc < 3) return kc_usage(argv[0], DC_USAGE_ARGS, "zone needs a domain name (zone <domain> [config_path | zone_file | -])");
        if (g_kc_zopt.quiet && !kc_be_quiet()) {
            fprintf(stderr, "karicheck: -q: cannot send the output to /dev/null: %s\n", strerror(errno));
            return 1;
        }
    }
    const char *cmd = argv[1];
    /* the commands that read the server's configuration keep root unless -u names a user (g_kc_user above says why); the standalone zone
     * mode drops in check_zone_run(), after its file is read */
    const bool standalone_zone = strcmp(cmd, "zone") == 0 && argc >= 4 && strstr(argv[3], ".conf") == NULL;
    if (g_kc_user && !standalone_zone && (strcmp(cmd, "conf") == 0 || strcmp(cmd, "zones") == 0 || strcmp(cmd, "zone") == 0 || strcmp(cmd, "db") == 0) &&
        kc_drop_privileges(g_kc_user) != 0)
        return 1;
    const char *default_config = KARIDNS_CONFDIR "/karidns.conf";
    if (access(default_config, F_OK) != 0 && access(KARIDNS_SYSCONFDIR "/karidns.conf", F_OK) == 0) {
        default_config = KARIDNS_SYSCONFDIR "/karidns.conf";
    }

    if (strcmp(cmd, "conf") == 0) {
        const char *cfg_path = (argc >= 3) ? argv[2] : default_config;
        server_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        return check_config(cfg_path, &cfg);
    } else if (strcmp(cmd, "zones") == 0) {
        const char *cfg_path = (argc >= 3) ? argv[2] : default_config;
        server_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        if (check_config(cfg_path, &cfg) != 0) return 1;

        int error_count = 0;
        int checked = 0;
        int skipped = 0;
        for (view_config_t *v = cfg.views; v; v = v->next) {
            for (zone_config_t *z = v->zones; z; z = z->next) {
                /* 型名はパーサが小文字の master/slave/forward/program に正規化している (D-23) */
                if (!z->type || strcmp(z->type, "master") == 0) {
                    if (!z->file) {   /* (a master zone without a file: nothing to read; fopen(NULL) is undefined) */
                        dns_diag(DIAG_INFO, DC_ZONE_SKIPPED, NULL, 0, "Skipping zone '%s': it has no zone file to check\n", z->domain);
                        skipped++;
                        continue;
                    }
                    if (check_zone(z->domain, z->file, false, z->is_catalog, zext(z)->file_format, z, &cfg, v) != 0) {
                        error_count++;
                    }
                    checked++;
                } else {
                    dns_diag(DIAG_INFO, DC_ZONE_SKIPPED, NULL, 0, "Skipping zone '%s' (type %s): no zone file to check\n", z->domain, z->type);
                    skipped++;
                }
            }
        }
        dns_diag_counts((unsigned)checked, (unsigned)skipped);
        dns_diag(DIAG_INFO, DC_ZONE_SUMMARY, NULL, 0, "Checked %d zones (%d skipped). Errors: %d\n", checked, skipped, error_count);
        return (error_count > 0) ? 1 : 0;
    } else if (strcmp(cmd, "zone") == 0) {
        const char *domain = argv[2];
        if (argc >= 4 && strstr(argv[3], ".conf") == NULL) {
            // Standalone mode: karicheck zone <domain> <zone_file_path>
            /* T4-L4: run by root, the file is read as root and parsed as nobody (or the -u user): check_zone_run() */
            dns_diag_counts(1, 0);
            return check_zone(domain, argv[3], true, false, NULL, NULL, NULL, NULL);
        } else {
            // From config: karicheck zone <domain> [config_path]
            const char *cfg_path = (argc >= 4) ? argv[3] : default_config;
            server_config_t cfg;
            memset(&cfg, 0, sizeof(cfg));
            if (check_config(cfg_path, &cfg) != 0) return 1;

            // Normalize domain for comparison (config parser adds trailing dot)
            char norm_domain[256];
            normalize_domain_fqdn(domain, norm_domain, sizeof(norm_domain));

            /* 同じゾーン名が複数の view にあれば、それぞれの view の定義を検査する (R-26) */
            int found = 0;
            int failed = 0;
            int program = 0;
            for (view_config_t *v = cfg.views; v; v = v->next) {
                for (zone_config_t *z = v->zones; z; z = z->next) {
                    if (strcasecmp(z->domain, norm_domain) != 0) continue;
                    found++;
                    if (g_kc_zopt.content_id && (!z->file || (z->type && strcasecmp(z->type, "program") == 0))) {
                        failed++;
                        dns_diag(DIAG_ERROR, DC_ZONE_CONTENT_ID, NULL, 0, "Zone '%s' has no content id: it has no zone file here (type %s); take the data from a transfer (karicheck(8), \"Content id\")\n",
                                 z->domain, z->type ? z->type : "master");
                    } else if (z->type && strcasecmp(z->type, "program") == 0) {
                        program++;
                        dns_diag(DIAG_INFO, DC_ZONE_PROGRAM_SKIPPED, NULL, 0, "Zone '%s' is type 'program'; skipping file validation.\n", z->domain);
                    } else if (!z->file) {   /* forward, or a zone given without a file: fopen(NULL) is undefined */
                        program++;   /* (counted as skipped) */
                        dns_diag(DIAG_INFO, DC_ZONE_SKIPPED, NULL, 0, "Zone '%s' (type %s) has no zone file to check\n", z->domain,
                                 z->type ? z->type : "master");
                    } else if (check_zone(z->domain, z->file, false, z->is_catalog, zext(z)->file_format, z, &cfg, v) != 0) {
                        failed++;
                    }
                    break;
                }
            }
            dns_diag_counts((unsigned)(found - program), (unsigned)program);
            if (found == 0) {
                dns_diag(DIAG_ERROR, DC_ZONE_NOT_FOUND, cfg_path, 0, "Zone '%s' not found in config %s\n", domain, cfg_path);
                return 1;
            }
            return failed > 0 ? 1 : 0;
        }
    } else if (strcmp(cmd, "db") == 0) {
        /* db [view] [config_path]: one argument is the configuration when it looks like a path, else a view */
        const char *view = NULL, *cfg_path = default_config;
        if (argc > 4) return kc_usage(argv[0], DC_USAGE_ARGS, "db takes at most a view and a configuration file");
        if (argc == 4) {
            view = argv[2];
            cfg_path = argv[3];
        } else if (argc == 3) {
            if (strchr(argv[2], '/') || (strlen(argv[2]) > 5 && strcmp(argv[2] + strlen(argv[2]) - 5, ".conf") == 0)) cfg_path = argv[2];
            else view = argv[2];
        }
        return kc_db_main(cfg_path, view);
    } else {
        return kc_usage(argv[0], DC_USAGE_COMMAND_UNKNOWN, "unknown command '%.64s'", cmd);
    }
    return 0;
}

int main(int argc, char **argv) {
#ifdef KARIDNS_DIAG_CODELOG
    /* test build only (make karicheck-codelog): KARICHECK_CODE_LOG=file appends the code of every message to it (tests/run_karicheck_codes_test.sh) */
    const char *code_log = getenv("KARICHECK_CODE_LOG");
    if (code_log && *code_log) dns_diag_code_log(code_log);
#endif
    /* 0.7: nothing of the shared parsers goes to the host's system log (named-checkconf writes none).  karicheck's messages are the
     * dns_diag() ones, as before: a parser site whose syslog line tells the user something gives dns_diag() its twin, the others are the
     * server's log only (tests/run_logging_test.sh, lint L2), so the syslog lines are dropped and nothing is printed twice. */
    klog_set_hook(karicheck_klog_drop);
    if (argc >= 2 && strcmp(argv[1], "--json") == 0) {
        /* --json comes before the command; stdout carries only the document, written when the run is over */
        argv[1] = argv[0];
        argv++;
        argc--;
        const int ci = argc >= 3 && strcmp(argv[1], "-u") == 0 ? 3 : 1;      /* (-u user comes between --json and the command) */
        const char *cmd = argc > ci ? argv[ci] : NULL;
        bool known = cmd && (strcmp(cmd, "conf") == 0 || strcmp(cmd, "zones") == 0 || strcmp(cmd, "zone") == 0 || strcmp(cmd, "db") == 0);
        dns_diag_json_start(known ? cmd : NULL, KARIDNS_VERSION);
    }
    int rc = kc_run(argc, argv);
    if (dns_diag_json_enabled() && dns_diag_json_finish(stdout, rc) != 0) {
        fprintf(stderr, "karicheck: cannot write the JSON document: %s\n", strerror(errno));
        if (rc == 0) rc = 1;
    }
    return rc;
}
