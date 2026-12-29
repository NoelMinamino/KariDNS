/* dns_ctrl_sup.c - see dns_ctrl_sup.h */
#include "dns_ctrl_sup.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netinet/in.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/capsicum.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include "ctl_rpc.h"
#include "dns_ctrl_link.h"
#include "dns_log.h"
#include "dns_utils.h"

#define CTRL_STOP_MS 2000                  /* between SIGTERM and SIGKILL when the partner has ended */
#define CTRL_NICE 10                       /* the control channel gives way to DNS (docs/kdctl1-spec.md 8.5) */
#define CTRL_UDP_BUF (512 * 1024)
#define CTRL_SETTLE_MS 1000                /* of a changed rate: the program that must not be the tighter one gets it first (14.2) */
#define CTRL_AS_MAX (512ull << 20)
#define CTRL_TX_AS_MAX (128ull << 20)
#define CTRL_UP_LOOK_MS 10000              /* does this host send to the upstreams from another address now? */
#define SERVE 0
#define TX 1

#define CTRL_LINK_ROOM (8 * (int)sizeof(ctrl_link_msg_t) + 4096)
#define CTRL_UPS_ROOM (64 * 1024)

int g_ctrl_reload_fd = -1, g_ctrl_link_fd = -1;

_Static_assert((int)CTRL_CEIL_READ == (int)CTL_R_READ && (int)CTRL_CEIL_RELOAD == (int)CTL_R_RELOAD && (int)CTRL_CEIL_RELOAD_ZONE == (int)CTL_R_RELOAD_ZONE && (int)CTRL_CEIL_RECONFIG == (int)CTL_R_RECONFIG &&
               (int)CTRL_CEIL_NOTIFY == (int)CTL_R_NOTIFY && (int)CTRL_CEIL_RETRANSFER == (int)CTL_R_RETRANSFER && (int)CTRL_CEIL_ROLLBACK == (int)CTL_R_ROLLBACK &&
               (int)CTRL_CEIL_BULK_GET == (int)CTL_R_BULK_GET && CTL_R_ALL == 2 * CTL_R_BULK_GET - 1, "one set of bits");
_Static_assert(KARIDNS_CTRL_LISTEN_MAX == CTL_TX_SOCKS && KARIDNS_CTRL_ALLOW_MAX == CTL_ALLOW_MAX, "the limits of the configuration are those of the protocol");

_Static_assert(KARIDNS_REPLICATES_MAX == CTL_KCA_SUBS && KARIDNS_UPSTREAMS_MAX == CTL_KCA_UPSTREAMS && CTRL_UPS_MAX + KARIDNS_CTRL_LISTEN_MAX < 64, "the limits of the configuration are those of the protocol, and karidns-ctrl has descriptors for them");

static void close_fd(int *fd) {
  if (*fd >= 0) close(*fd);
  *fd = -1;
}

static const char *exit_text(int code) {
  switch (code) {
    case CTL_EXIT_USAGE: return "it does not know the arguments of this server: karidns and karidns-ctrl are of different versions";
    case CTL_EXIT_LINK: return "karidns and karidns-ctrl are of different versions: update both packages and restart the server";
    case CTL_EXIT_SELFTEST: return "its OpenSSL cannot do what the remote control channel needs";
    case CTL_EXIT_SOCKET: return "a UDP socket was tampered with; it is replaced";
    case CTL_EXIT_STATE: return "its state directory cannot be used";
    case CTL_EXIT_TORN: return "a state file was replaced, but is not sure to stay";
    case CTL_EXIT_PARTNER: return "the other process of the pair has ended, or does not answer";
    case CTL_EXIT_BACKEND: return "its connection to the server has ended";
    default: return NULL;
  }
}

/* ---- the configuration ---- */

static void set_from(ctl_set_t *t, const remote_control_config_t *r) {
  memset(t, 0, sizeof(*t));
  t->ceiling = r->ceiling;
  t->rate = r->bulk_rate;
  t->dgrams = ctl_set_dgrams(t->rate);
  t->allow_set = r->allow_set;
  t->nallow = (uint16_t)r->allow_count;
  for (int i = 0; i < r->allow_count; i++) {
    t->allow[i].family = r->allow[i].family == AF_INET ? 4 : 6;
    t->allow[i].prefix = r->allow[i].prefix;
    memcpy(t->allow[i].addr, r->allow[i].addr, 16);
  }
}

/* what takes a restart, as a text: two of them are the same when nothing of it has changed */
static void fixed_text(const server_config_t *cfg, char *out, size_t len) {
  size_t n = 0;
  out[0] = '\0';
  for (int i = 0; i < cfg->remote.listen_count && n < len; i++) n += (size_t)snprintf(out + n, len - n, "%s#%u ", cfg->remote.listen[i].text, (unsigned)cfg->remote.listen[i].port);
  if (n < len) snprintf(out + n, len - n, "%s %s %s %s", cfg_ctrl_state_dir(cfg), cfg_ctrl_socket(cfg), cfg_ctrl_path(cfg), cfg_ctrl_tx_path(cfg));
}

static void users_text(const server_config_t *cfg, char *out, size_t len) { snprintf(out, len, "%s %s", cfg->remote.user, cfg->remote.tx_user); }

/* Writes what the pipe takes.  The program assembles a set, so the rest can come later; a newer set waits until this one is out */
static void feed_go_on(ctrl_sup_t *s, ctrl_feed_t *f) {
  if (f->fd < 0) return;
  if (f->len == 0 && f->due && dns_mono_ms() >= f->due_ms) {
    f->due = false;
    f->len = ctl_set_put(f->out, &s->set);
    f->at = 0;
  }
  if (f->len == 0) return;
  const ssize_t n = write(f->fd, f->out + f->at, f->len - f->at);
  if (n > 0) f->at += (size_t)n;
  else if (n < 0 && errno != EAGAIN && errno != EINTR) f->at = f->len;      /* (the program is gone; the next one gets the set at its start) */
  if (f->at >= f->len) f->len = 0;
}

/* A set for one program now, which is not the one in force: the old rate with the new allow-from and ceiling, until the other program has the new rate */
static void feed_between(ctrl_feed_t *f, const ctl_set_t *t) {
  if (f->fd < 0 || f->len) return;         /* (half a set is out: this one is left out, and the present one comes in a second) */
  f->len = ctl_set_put(f->out, t);
  f->at = 0;
}

static void ups_take(ctrl_sup_t *s, const server_config_t *cfg);

/* The Backend has taken a new configuration: read the same file, and take the values that need no restart.  Nothing comes from the Backend */
static void reload(ctrl_sup_t *s) {
  char now[sizeof(s->fixed)], users[sizeof(s->users)];
  ctl_set_t t;
  server_config_t *c = child_config_read(s->config_path, "[CTRL]");
  if (!c) return;
  if (!c->remote.present) {
    syslog(LOG_NOTICE, "[CTRL] remote-control is not in the configuration any more: the remote control channel ends with the next restart of the server");
  } else {
    fixed_text(c, now, sizeof(now));
    users_text(c, users, sizeof(users));
    if (strcmp(now, s->fixed) != 0 || (!s->no_users && strcmp(users, s->users) != 0)) syslog(LOG_NOTICE, "[CTRL] listen-on, a user or a path of remote-control has changed: it takes effect after a restart of the server");
    ups_take(s, c);
    set_from(&t, &c->remote);
    if (memcmp(&t, &s->set, sizeof(t)) != 0) {
      const int first = t.rate >= s->set.rate ? TX : SERVE;      /* the helper's ceiling must never be the tighter one */
      ctl_set_t between = t;
      between.rate = s->set.rate;
      between.dgrams = s->set.dgrams;
      const bool wait = t.rate != s->set.rate;
      s->set = t;
      s->feed[first].due = s->feed[1 - first].due = true;
      s->feed[first].due_ms = dns_mono_ms();
      s->feed[1 - first].due_ms = dns_mono_ms() + (wait ? CTRL_SETTLE_MS : 0);
      if (wait) feed_between(&s->feed[1 - first], &between);
      syslog(LOG_NOTICE, "[CTRL] allow-from, permissions-ceiling and bulk-rate-limit of remote-control were read again");
    }
  }
  free_server_config_fields(c);
  free(c);
}

/* ---- the sockets ---- */

static socklen_t addr_fill(struct sockaddr_storage *ss, const listen_addr_t *la) {
  memset(ss, 0, sizeof(*ss));
  if (la->family == AF_INET) {
    struct sockaddr_in *const a = (struct sockaddr_in *)(void *)ss;
    a->sin_family = AF_INET;
    a->sin_port = htons(la->port);
    memcpy(&a->sin_addr, la->addr, 4);
    return sizeof(*a);
  }
  struct sockaddr_in6 *const a = (struct sockaddr_in6 *)(void *)ss;
  a->sin6_family = AF_INET6;
  a->sin6_port = htons(la->port);
  memcpy(&a->sin6_addr, la->addr, 16);
  return sizeof(*a);
}

/* A UDP socket with what the protocol needs, bound to nothing yet.  -1: errno */
static int udp_socket(int family) {
  const int one = 1, buf = CTRL_UDP_BUF;
  const int fd = socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) return -1;
  (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
  bool ok = true;
  if (family == AF_INET) ok = setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &one, sizeof(one)) == 0;
  else ok = setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) == 0 && setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, &one, sizeof(one)) == 0;
  if (ok) return fd;
  const int e = errno;
  close(fd);
  errno = e;
  return -1;
}

/* again: the address is, or was, bound to a socket of ours that has been tampered with: SO_REUSEPORT lets the new one in beside it (14.2).  -1: errno */
static int udp_open(const listen_addr_t *la, bool again) {
  struct sockaddr_storage ss;
  const int one = 1;
  const socklen_t sl = addr_fill(&ss, la);
  const int fd = udp_socket(la->family);
  if (fd < 0) return -1;
  if ((!again || setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) == 0) && bind(fd, (struct sockaddr *)&ss, sl) == 0) return fd;
  const int e = errno;
  close(fd);
  errno = e;
  return -1;
}

/* ---- the sockets to the upstreams of replicate ---- */

/* Connected to its address, from: the address of this host.  -1: there is no way to it now */
static int up_open(const listen_addr_t *to, uint8_t from[16]) {
  struct sockaddr_storage ss;
  socklen_t l = addr_fill(&ss, to);
  const int fd = udp_socket(to->family);
  memset(from, 0, 16);
  if (fd < 0) return -1;
  bool ok = connect(fd, (struct sockaddr *)&ss, l) == 0;
  l = sizeof(ss);
  ok = ok && getsockname(fd, (struct sockaddr *)&ss, &l) == 0;
  if (ok) {
    if (to->family == AF_INET) memcpy(from, &((const struct sockaddr_in *)(const void *)&ss)->sin_addr, 4);
    else memcpy(from, &((const struct sockaddr_in6 *)(const void *)&ss)->sin6_addr, 16);
    return fd;
  }
  close(fd);
  return -1;
}

static void up_drop(ctrl_sup_t *s, int i) {
  close_fd(&s->up[i].fd);
  s->up[i] = s->up[--s->nup];
}

/* The addresses that the configuration names now */
static void ups_take(ctrl_sup_t *s, const server_config_t *cfg) {
  bool named[CTRL_UPS_MAX] = { false };
  for (const view_config_t *v = cfg->views; v; v = v->next)
    for (const replicate_t *r = v->replicates; r; r = r->next)
      for (int k = 0; k < r->nup; k++) {
        const listen_addr_t *const a = &r->up[k].addr;
        int i = 0;
        while (i < s->nup && !(s->up[i].to.family == a->family && s->up[i].to.port == a->port && memcmp(s->up[i].to.addr, a->addr, 16) == 0)) i++;
        if (i == CTRL_UPS_MAX) continue;   /* (two reloads that change all of them, and karidns-ctrl has not looked in between: this one comes with the next reload or start) */
        if (i == s->nup) s->up[s->nup++] = (ctrl_up_t){ .to = *a, .fd = -1, .gone = true };
        named[i] = true;
      }
  for (int i = 0; i < s->nup; i++) {       /* (nothing is said of one that stays) */
    if (s->up[i].gone == named[i]) s->up[i].due = true;
    s->up[i].gone = !named[i];
  }
  s->up_look_ms = 0;
}

/* Is there a way to each of them, and from the same address as before?  A connected socket keeps the address that it began with, also when the host has lost it */
static void ups_look(ctrl_sup_t *s) {
  uint8_t from[16];
  if (dns_mono_ms() < s->up_look_ms) return;
  s->up_look_ms = dns_mono_ms() + CTRL_UP_LOOK_MS;
  for (int i = 0; i < s->nup; i++) {
    ctrl_up_t *const u = &s->up[i];
    int fd = u->gone ? -1 : up_open(&u->to, from);
    if (fd >= 0 && (u->fd < 0 || memcmp(from, u->from, 16) != 0)) {
      close_fd(&u->fd);
      u->fd = fd;
      fd = -1;
      memcpy(u->from, from, 16);
      u->due = true;
    }
    close_fd(&fd);
  }
}

/* What karidns-ctrl has to hear: a socket with the rights to send and receive, and no other, or that there is none for this address any more.  false: not now */
static bool up_say(ctrl_sup_t *s, const ctrl_up_t *u) {
  ctl_upmsg_t m = { .gone = u->gone, .to = { .family = u->to.family == AF_INET ? 4 : 6, .port = u->to.port } };
  uint8_t b[CTL_UPMSG_LEN];
  cap_rights_t r;
  memcpy(m.to.addr, u->to.addr, 16);
  ctl_upmsg_put(b, &m);
  if (u->gone) return child_send_fds(s->up_fd, b, sizeof(b), NULL, 0);
  int fd = fcntl(u->fd, F_DUPFD_CLOEXEC, 0);
  cap_rights_init(&r, CAP_RECV, CAP_SEND, CAP_EVENT);
  const bool ok = fd >= 0 && limit_fd_rights(fd, &r, "socket to an upstream") && child_send_fds(s->up_fd, b, sizeof(b), &fd, 1);
  close_fd(&fd);
  return ok;
}

static void ups_go_on(ctrl_sup_t *s) {
  ups_look(s);
  for (int i = 0; i < s->nup;) {
    ctrl_up_t *const u = &s->up[i];
    if (s->up_fd >= 0 && u->due && (u->gone || u->fd >= 0)) {
      if (!up_say(s, u)) return;           /* (the next turn) */
      u->due = false;
    }
    if (u->gone && (!u->due || s->up_fd < 0)) up_drop(s, i);
    else i++;
  }
}

/* Is it bound to its address and connected to nobody?  The helper has the right to change both, and the state belongs to the socket: it stays when the process is gone */
static bool udp_sound(int fd, const listen_addr_t *la) {
  struct sockaddr_storage ss;
  socklen_t l = sizeof(ss);
  if (getpeername(fd, (struct sockaddr *)&ss, &l) == 0 || errno != ENOTCONN) return false;
  l = sizeof(ss);
  memset(&ss, 0, sizeof(ss));
  if (getsockname(fd, (struct sockaddr *)&ss, &l) != 0 || ss.ss_family != la->family) return false;
  const struct sockaddr_in *const a4 = (const struct sockaddr_in *)(const void *)&ss;
  const struct sockaddr_in6 *const a6 = (const struct sockaddr_in6 *)(const void *)&ss;
  if (la->family == AF_INET) return ntohs(a4->sin_port) == la->port && memcmp(&a4->sin_addr, la->addr, 4) == 0;
  return ntohs(a6->sin6_port) == la->port && memcmp(&a6->sin6_addr, la->addr, 16) == 0;
}

/* Before every start of the pair, when both programs are collected: every socket is sound, or a new one takes its place.  The check decides, not whether a bind succeeds: beside a socket
 * with SO_REUSEPORT that is sound it would succeed too */
static bool sockets_ready(ctrl_sup_t *s, char *err, size_t errlen) {
  for (int i = 0; i < s->nsock; i++) {
    if (s->udp[i] >= 0 && udp_sound(s->udp[i], &s->addr[i])) continue;
    const bool was = s->udp[i] >= 0;
    const int fd = udp_open(&s->addr[i], was);
    if (fd < 0) {
      snprintf(err, errlen, "cannot bind UDP %s port %d for remote control: %s", s->addr[i].text, (int)s->addr[i].port, strerror(errno));
      if (was) syslog(LOG_CRIT, "[CTRL] (ctrl.socket) A socket that was tampered with cannot be replaced: UDP %s port %d: %s", s->addr[i].text, (int)s->addr[i].port, strerror(errno));
      return false;
    }
    close_fd(&s->udp[i]);
    s->udp[i] = fd;
    if (was) syslog(LOG_WARNING, "[CTRL] The UDP socket %s port %d was replaced", s->addr[i].text, (int)s->addr[i].port);
  }
  return true;
}

/* The directory of the admin socket: of root, and nobody else can write there.  -1: err */
static int admin_dir_open(const char *path, char *leaf, size_t leaflen, char *err, size_t errlen) {
  char dir[104];
  struct stat st;
  snprintf(dir, sizeof(dir), "%s", path);
  char *const slash = strrchr(dir, '/');   /* (the parser takes absolute paths only) */
  snprintf(leaf, leaflen, "%s", slash + 1);
  slash[slash == dir ? 1 : 0] = '\0';
  if (mkdir(dir, 0755) != 0 && errno != EEXIST && errno != EISDIR) {
    snprintf(err, errlen, "cannot make the directory '%s' of admin-socket: %s", dir, strerror(errno));
    return -1;
  }
  const int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0 || fstat(fd, &st) != 0) snprintf(err, errlen, "cannot open the directory '%s' of admin-socket: %s", dir, strerror(errno));
  else if (st.st_uid != geteuid() || (st.st_mode & 022) || !leaf[0]) snprintf(err, errlen, "the directory '%s' of admin-socket must belong to root and must not be writable by others", dir);
  else return fd;
  if (fd >= 0) close(fd);
  return -1;
}

/* The admin socket, mode 0600.  What a crash has left there is removed: a socket of root on which nobody answers.  -1: err */
static int admin_open(const char *path, char *err, size_t errlen) {
  char leaf[104];
  struct stat st;
  struct sockaddr_un un;
  const int dir = admin_dir_open(path, leaf, sizeof(leaf), err, errlen);
  if (dir < 0) return -1;
  memset(&un, 0, sizeof(un));
  un.sun_family = AF_UNIX;
  snprintf(un.sun_path, sizeof(un.sun_path), "%s", leaf);
  if (fstatat(dir, leaf, &st, AT_SYMLINK_NOFOLLOW) == 0) {
    const int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    const bool alive = probe < 0 || connectat(dir, probe, (struct sockaddr *)&un, sizeof(un)) == 0;
    if (probe >= 0) close(probe);
    if (!S_ISSOCK(st.st_mode) || st.st_uid != geteuid() || alive) {
      snprintf(err, errlen, "admin-socket '%s' is %s", path, alive ? "in use by another server" : "there already, and is not a socket of an earlier start");
      close(dir);
      return -1;
    }
    (void)unlinkat(dir, leaf, 0);
  }
  const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  const mode_t old = umask(0177);
  const bool ok = fd >= 0 && bindat(dir, fd, (struct sockaddr *)&un, sizeof(un)) == 0 && listen(fd, 16) == 0;
  if (!ok) snprintf(err, errlen, "cannot make admin-socket '%s': %s", path, strerror(errno));
  umask(old);
  close(dir);
  if (ok) return fd;
  if (fd >= 0) close(fd);
  return -1;
}

/* ---- the group ---- */

static bool ident(const char *user, uid_t *uid, gid_t *gid, void *arg) {
  const struct passwd *const pw = getpwnam(user);
  (void)arg;
  if (!pw) return false;
  *uid = pw->pw_uid;
  *gid = pw->pw_gid;
  return true;
}

static void who_from(program_guard_who_t *w, const run_identity_t *id) {
  memset(w, 0, sizeof(*w));
  if (!id || !id->has_user) return;
  w->present = w->uid_known = w->gid_known = true;
  w->uid = id->uid;
  w->gid = id->gid;
}

/* How this server presents itself to a peer that enrolls: its host name, in the characters of a name (docs/kdctl1-spec.md 4) */
static void server_name(char out[CTL_NAME_LEN]) {
  char h[256] = "";
  size_t n = 0;
  (void)gethostname(h, sizeof(h) - 1);
  for (const char *p = h; *p && n < CTL_NAME_LEN - 1; p++) out[n++] = isalnum((unsigned char)*p) || *p == '.' || *p == '_' ? *p : '-';
  out[n] = '\0';
  if (n == 0) snprintf(out, CTL_NAME_LEN, "karidns");
}

static const char k_not_root[] = "remote-control needs karidns started as root: its two processes run as users of their own";

/* The two users of cfg, and nobody else runs as one of them */
static bool users_take(ctrl_sup_t *s, const server_config_t *cfg, char *err, size_t errlen) {
  program_guard_who_t who[2];
  if (!remote_control_users_check(cfg, &s->live, ident, NULL, who, err, errlen)) return false;
  memcpy(s->who, who, sizeof(who));
  s->id.uid = who[SERVE].uid;
  s->id.gid = who[SERVE].gid;
  users_text(cfg, s->users, sizeof(s->users));
  s->no_users = false;
  return true;
}

/* no_users: with what the file says now.  The account can have been made meanwhile, or its name corrected */
static bool users_again(ctrl_sup_t *s, char *err, size_t errlen) {
  server_config_t *const c = child_config_read(s->config_path, "[CTRL]");
  snprintf(err, errlen, "remote-control: its users are not known, and the configuration cannot be read again");
  if (!c) return false;
  if (!c->remote.present) snprintf(err, errlen, "remote-control is not in the configuration any more");
  const bool ok = c->remote.present && users_take(s, c, err, errlen);
  free_server_config_fields(c);
  free(c);
  return ok;
}

/* At the start of the server a mistake refuses it, where the operator sees the reason.  After a crash (env->restarted) DNS comes up whatever is wrong here: the start of the pair says
 * it again, loudly, and is tried again */
static bool h_init(child_group_t *g, const child_env_t *env, char *err, size_t errlen) {
  ctrl_sup_t *const s = g->ctx;
  const server_config_t *const cfg = env->cfg;
  char leaf[104];
  s->restarted = env->restarted;
  s->not_root = geteuid() != 0;
  if (s->not_root && !env->restarted) {
    snprintf(err, errlen, "%s", k_not_root);
    return false;
  }
  /* who the other processes really are, not what this reading of the file says */
  who_from(&s->live.server, env->run_id);
  who_from(&s->live.loader, env->loader_id);
  s->id = (run_identity_t){ .privileged = true, .has_user = true, .has_group = true, .uid = (uid_t)-1, .gid = (gid_t)-1 };
  s->no_users = !users_take(s, cfg, err, errlen);
  if (s->no_users && !env->restarted) return false;
  g->id[SERVE] = &s->id;
  if (snprintf(g->path[SERVE], sizeof(g->path[SERVE]), "%s", cfg_ctrl_path(cfg)) >= (int)sizeof(g->path[SERVE]) || snprintf(g->path[TX], sizeof(g->path[TX]), "%s", cfg_ctrl_tx_path(cfg)) >= (int)sizeof(g->path[TX]) ||
      snprintf(s->config_path, sizeof(s->config_path), "%s", env->config_path ? env->config_path : "") >= (int)sizeof(s->config_path)) {
    snprintf(err, errlen, "remote-control: a path is too long");
    if (!env->restarted) return false;
    g->path[SERVE][0] = '\0';               /* (no program: the start of the pair says so) */
  }
  snprintf(s->state_dir, sizeof(s->state_dir), "%s", cfg_ctrl_state_dir(cfg));
  snprintf(s->admin_socket, sizeof(s->admin_socket), "%s", cfg_ctrl_socket(cfg));
  fixed_text(cfg, s->fixed, sizeof(s->fixed));
  users_text(cfg, s->users, sizeof(s->users));
  set_from(&s->set, &cfg->remote);
  server_name(s->name);
  s->nsock = cfg->remote.listen_count;
  for (int i = 0; i < s->nsock; i++) s->addr[i] = cfg->remote.listen[i];
  ups_take(s, cfg);
  g->enabled = true;
  if (env->restarted) return true;         /* (a server that was there and crashed comes up in any case; what is wrong is said by the start of the pair) */
  if (!child_group_check(g, err, errlen)) return false;
  /* Tried now, where the terminal still sees the reason; bound for good by h_open(), once it is sure that no other server runs.  The admin socket itself is not touched before that */
  const int dir = admin_dir_open(s->admin_socket, leaf, sizeof(leaf), err, errlen);
  if (dir < 0) return false;
  close(dir);
  for (int i = 0; i < s->nsock; i++) {
    const int fd = udp_open(&s->addr[i], false);
    if (fd < 0) {
      snprintf(err, errlen, "cannot bind UDP %s port %d for remote-control: %s", s->addr[i].text, (int)s->addr[i].port, strerror(errno));
      return false;
    }
    close(fd);
  }
  return true;
}

static bool h_open(child_group_t *g, char *err, size_t errlen) {
  ctrl_sup_t *const s = g->ctx;
  int q[2], c[2];
  cap_rights_t w, in;
  if (!child_dgram_pair(c, CTRL_LINK_ROOM)) {
    snprintf(err, errlen, "no descriptors for remote-control: %s", strerror(errno));
    return s->restarted;
  }
  s->link_fd = c[0];
  g_ctrl_link_fd = c[1];
  if (pipe2(q, O_CLOEXEC | O_NONBLOCK) != 0) {
    snprintf(err, errlen, "no descriptors for remote-control: %s", strerror(errno));
    return s->restarted;
  }
  s->req_fd = q[0];
  g_ctrl_reload_fd = q[1];
  cap_rights_init(&w, CAP_WRITE);
  cap_rights_init(&in, CAP_READ, CAP_EVENT);
  if (!limit_fd_rights(g_ctrl_link_fd, &in, "remote control link")) {
    snprintf(err, errlen, "the socket for the connection between karidns-ctrl and the server cannot be limited: %s", strerror(errno));
    close_fd(&g_ctrl_link_fd);
    close_fd(&s->link_fd);
    if (!s->restarted) return false;
  }
  if (!limit_fd_rights(g_ctrl_reload_fd, &w, "remote control reload pipe")) {
    snprintf(err, errlen, "the pipe for the reloads of remote-control cannot be limited: %s", strerror(errno));
    close_fd(&g_ctrl_reload_fd);           /* (a Backend without it: a reload does not reach the pair) */
    if (!s->restarted) return false;
  }
  bool ok = sockets_ready(s, err, errlen);
  if (ok) {
    s->admin_fd = admin_open(s->admin_socket, err, errlen);
    ok = s->admin_fd >= 0;
  }
  return ok || s->restarted;               /* (after a crash DNS comes up all the same: h_prepare() tries again, with the waits of the pair) */
}

static void h_after_fork_manager(child_group_t *g) {
  const ctrl_sup_t *const s = g->ctx;
  close_fd(&g_ctrl_reload_fd);
  close_fd(&g_ctrl_link_fd);
  if (!child_fd_sigio(s->req_fd)) syslog(LOG_WARNING, "[CTRL] Cannot arm SIGIO: %m; a change of remote-control waits for the next poll");
}

static void start_close(ctrl_sup_t *s) {
  for (int i = 0; i < 2; i++) {
    close_fd(&s->start.set[i]);
    close_fd(&s->start.rec[i]);
    close_fd(&s->start.flushed[i]);
    close_fd(&s->start.ask[i]);
    close_fd(&s->start.answer[i]);
    close_fd(&s->start.want[i]);
    close_fd(&s->start.zones[i]);
    close_fd(&s->start.got[i]);
    close_fd(&s->start.need[i]);
    close_fd(&s->start.ups[i]);
  }
}

static void feeds_close(ctrl_sup_t *s) {
  close_fd(&s->up_fd);
  for (int i = 0; i < 2; i++) {
    close_fd(&s->feed[i].fd);
    s->feed[i].len = s->feed[i].at = 0;
    s->feed[i].due = false;
  }
}

/* Above all the UDP sockets: a copy in another process would keep the port bound when a socket has to be replaced */
static void h_close_in_child(child_group_t *g, child_role_t role) {
  ctrl_sup_t *const s = g->ctx;
  for (int i = 0; i < KARIDNS_CTRL_LISTEN_MAX; i++) close_fd(&s->udp[i]);
  for (int i = 0; i < s->nup; i++) close_fd(&s->up[i].fd);
  close_fd(&s->admin_fd);
  close_fd(&s->req_fd);
  close_fd(&s->link_fd);
  start_close(s);
  feeds_close(s);
  if (role == CHILD_ROLE_BACKEND) return;
  close_fd(&g_ctrl_reload_fd);
  close_fd(&g_ctrl_link_fd);
}

/* The descriptors are those of CTL_FD_* and CTL_TXFD_* (ctl_txrec.h) */
static bool h_prepare(child_group_t *g, child_start_t *st, char *err, size_t errlen) {
  ctrl_sup_t *const s = g->ctx;
  static cap_rights_t in, out, wr, adm, rx, tx, ups;
  char families[KARIDNS_CTRL_LISTEN_MAX + 1] = "";
  if (s->not_root) {
    snprintf(err, errlen, "%s", k_not_root);
    return false;
  }
  if (s->no_users && !users_again(s, err, errlen)) return false;
  if (s->link_fd < 0) {                    /* (the Backend has no other end, and cannot get one any more) */
    snprintf(err, errlen, "there is no way to connect karidns-ctrl with the server since the crash: restart the server");
    return false;
  }
  if (!sockets_ready(s, err, errlen)) return false;
  if (s->admin_fd < 0) s->admin_fd = admin_open(s->admin_socket, err, errlen);
  if (s->admin_fd < 0) return false;
  int p[2];
  bool ok = true;
  for (int i = 0; ok && i < 2; i++) {
    ok = pipe2(p, O_CLOEXEC | O_NONBLOCK) == 0;
    if (ok) s->start.set[i] = p[0], s->feed[i].fd = p[1];
  }
  ok = ok && pipe2(s->start.rec, O_CLOEXEC | O_NONBLOCK) == 0 && pipe2(s->start.flushed, O_CLOEXEC | O_NONBLOCK) == 0 && pipe2(s->start.ask, O_CLOEXEC | O_NONBLOCK) == 0 &&
       pipe2(s->start.answer, O_CLOEXEC | O_NONBLOCK) == 0 && pipe2(s->start.want, O_CLOEXEC | O_NONBLOCK) == 0 && pipe2(s->start.zones, O_CLOEXEC | O_NONBLOCK) == 0 &&
       pipe2(s->start.got, O_CLOEXEC | O_NONBLOCK) == 0 && pipe2(s->start.need, O_CLOEXEC | O_NONBLOCK) == 0 && child_dgram_pair(s->start.ups, CTRL_UPS_ROOM);
  if (!ok) {
    snprintf(err, errlen, "no descriptors: %s", strerror(errno));
    start_close(s);
    feeds_close(s);
    return false;
  }
  for (int i = 0; i < 2; i++) {            /* the first set is there before the program is (an empty pipe takes it whole) */
    s->feed[i].due = true;
    s->feed[i].due_ms = 0;
    feed_go_on(s, &s->feed[i]);
  }
  s->up_fd = s->start.ups[0];              /* ... and so are the sockets to the upstreams */
  s->start.ups[0] = -1;
  for (int i = 0; i < s->nup; i++) s->up[i].due = true;
  ups_go_on(s);
  cap_rights_init(&in, CAP_READ, CAP_EVENT);
  cap_rights_init(&out, CAP_WRITE, CAP_EVENT);
  cap_rights_init(&wr, CAP_WRITE);
  cap_rights_init(&adm, CAP_ACCEPT, CAP_EVENT, CAP_READ, CAP_WRITE, CAP_GETSOCKOPT);      /* (an accepted socket takes over those of the listener) */
  cap_rights_init(&rx, CAP_RECV, CAP_EVENT, CAP_GETPEERNAME, CAP_GETSOCKNAME);
  cap_rights_init(&tx, CAP_SEND, CAP_CONNECT, CAP_EVENT);
  cap_rights_init(&ups, CAP_RECV, CAP_EVENT);
  child_start_t *const a = &st[SERVE], *const b = &st[TX];
  a->log_rights = b->log_rights = &wr;
  child_fd(a, s->start.set[SERVE], &in);
  child_fd(a, s->admin_fd, &adm);
  child_fd(a, s->start.rec[1], &out);
  child_fd(a, s->start.flushed[0], &in);
  child_fd(a, s->start.answer[0], &in);
  child_fd(a, s->start.ask[1], &out);
  child_fd(a, s->start.zones[0], &in);
  child_fd(a, s->start.want[1], &out);
  child_fd(a, s->start.need[0], &in);
  child_fd(a, s->start.got[1], &out);
  child_fd(a, s->start.ups[1], &ups);
  child_fd(b, s->start.set[TX], &in);
  child_fd(b, s->start.rec[0], &in);
  child_fd(b, s->start.flushed[1], &wr);
  child_arg(a, "serve");
  child_arg(a, "--link");
  child_arg(a, "%d", CTL_LINK_VERSION);
  child_arg(a, "--name");
  child_arg(a, "%s", s->name);
  child_arg(a, "--state-dir");
  child_arg(a, "%s", s->state_dir);
  for (int i = 0; i < s->nsock; i++) {
    child_fd(a, s->udp[i], &rx);
    child_fd(b, s->udp[i], &tx);
    child_arg(a, "--addr");
    child_arg(a, "%s#%d", s->addr[i].text, (int)s->addr[i].port);
    families[i] = s->addr[i].family == AF_INET ? '4' : '6';
    families[i + 1] = '\0';
  }
  child_arg(b, "--link");
  child_arg(b, "%d", CTL_LINK_VERSION);
  child_arg(b, "--socks");
  child_arg(b, "%s", families);
  child_arg(b, "--uid");
  child_arg(b, "%u", (unsigned)s->who[TX].uid);
  child_arg(b, "--gid");
  child_arg(b, "%u", (unsigned)s->who[TX].gid);
  return true;
}

/* The Backend gets its ends of the six pipes to karidns-ctrl, each with the rights that it needs */
static void link_hand(ctrl_sup_t *s) {
  const ctrl_link_msg_t m = { CTRL_LINK_MAGIC, (uint32_t)s->g.starts };
  int fds[CTRL_LINK_FDS], *const mine[CTRL_LINK_FDS] = { &s->start.ask[0], &s->start.answer[1], &s->start.want[0], &s->start.zones[1], &s->start.got[0], &s->start.need[1] };      /* (in the order of ctrl_link_fd_t) */
  cap_rights_t in, out;
  cap_rights_init(&in, CAP_READ, CAP_EVENT);
  cap_rights_init(&out, CAP_WRITE, CAP_EVENT);
  if (!limit_fd_rights(s->start.ask[0], &in, "remote control requests") || !limit_fd_rights(s->start.answer[1], &out, "remote control answers") ||
      !limit_fd_rights(s->start.want[0], &in, "requests for zones") || !limit_fd_rights(s->start.zones[1], &out, "zones of the feeds") ||
      !limit_fd_rights(s->start.got[0], &in, "zones of other servers") || !limit_fd_rights(s->start.need[1], &out, "what is needed of them")) {
    child_group_kill(&s->g, "the pipes to the server cannot be limited");
    return;
  }
  for (int i = 0; i < CTRL_LINK_FDS; i++) {      /* (child_group_hand() has them now, whatever comes of it) */
    fds[i] = *mine[i];
    *mine[i] = -1;
  }
  (void)child_group_hand(&s->g, s->link_fd, &m, sizeof(m), fds, CTRL_LINK_FDS);
}

/* Each program, and the Backend, learns from the end of a pipe that the other side is gone, so nobody else may keep a copy */
static void h_started(child_group_t *g, bool ok) {
  ctrl_sup_t *const s = g->ctx;
  if (ok) link_hand(s);
  start_close(s);
  if (!ok) feeds_close(s);
}

static void h_ended(child_group_t *g) { feeds_close(g->ctx); }

static void h_tick(child_group_t *g) {
  ctrl_sup_t *const s = g->ctx;
  uint32_t q[256];
  for (int i = 0; i < 64 && s->req_fd >= 0; i++) {       /* (several are one reload; a pipe takes no more than this) */
    const ssize_t n = read(s->req_fd, q, sizeof(q));
    if (n == 0) close_fd(&s->req_fd);      /* (it would be readable for ever) */
    if (n < (ssize_t)sizeof(q[0])) break;
    child_reread_ask(&s->reread, q[(size_t)n / sizeof(q[0]) - 1]);
  }
  if (child_reread_due(&s->reread)) reload(s);
  for (int i = 0; i < 2; i++) feed_go_on(s, &s->feed[i]);
  ups_go_on(s);
}

static int h_wait_ms(const child_group_t *g) {
  const ctrl_sup_t *const s = g->ctx;
  int t = child_reread_wait_ms(&s->reread);
  if (t < 0 || t > 1000) t = 1000;         /* (the backstop for a SIGIO that did not come) */
  for (int i = 0; i < 2; i++) {
    const ctrl_feed_t *const f = &s->feed[i];
    if (f->fd < 0) continue;
    if (f->len && t > 20) t = 20;
    else if (f->due) {
      const int64_t left = f->due_ms - dns_mono_ms();
      if (left < t) t = left > 0 ? (int)left : 0;
    }
  }
  return t;
}

static const child_ops_t k_ops = {
  .init = h_init, .open = h_open, .after_fork_manager = h_after_fork_manager, .close_in_child = h_close_in_child, .prepare = h_prepare, .started = h_started, .ended = h_ended,
  .tick = h_tick, .wait_ms = h_wait_ms,
};

void ctrl_sup_setup(ctrl_sup_t *s) {
  memset(s, 0, sizeof(*s));
  for (int i = 0; i < KARIDNS_CTRL_LISTEN_MAX; i++) s->udp[i] = -1;
  s->admin_fd = s->req_fd = s->link_fd = s->up_fd = s->feed[0].fd = s->feed[1].fd = -1;
  for (int i = 0; i < 2; i++) {
    s->start.set[i] = s->start.rec[i] = s->start.flushed[i] = s->start.ask[i] = s->start.answer[i] = s->start.want[i] = s->start.zones[i] = -1;
    s->start.got[i] = s->start.need[i] = s->start.ups[i] = -1;
  }
  s->prog[SERVE] = (child_prog_t){
    .name = "karidns-ctrl",
    .log = { "[CTRL]", "karidns-ctrl", LOGC_GENERAL, LOG_CRIT },      /* (a revocation that is not durable, a second key for one code: somebody has to look at it now) */
    .log_nonblock = true,
    .exit_text = exit_text,
    /* it holds the key of this server: no copy of itself, no core file */
    .lim = { .nproc = CHILD_LIMIT(0), .nofile = CHILD_LIMIT(128), .core = CHILD_LIMIT(0), .as = CHILD_LIMIT(CTRL_AS_MAX), .no_new_privs = CHILD_NNP_ON },
    .nice = CTRL_NICE,
  };
  s->prog[TX] = (child_prog_t){
    .name = "karidns-ctrl-tx",
    .log = { "[CTRL]", "karidns-ctrl-tx", LOGC_GENERAL, LOG_ERR },
    .log_nonblock = true,
    .exit_text = exit_text,
    .own_drop = true,                      /* it needs root for chroot(), and gives it up before it reads anything */
    .lim = { .nproc = CHILD_LIMIT(0), .nofile = CHILD_LIMIT(32), .core = CHILD_LIMIT(0), .as = CHILD_LIMIT(CTRL_TX_AS_MAX), .no_new_privs = CHILD_NNP_ON },
    .nice = CTRL_NICE,
  };
  s->g.name = "the remote control channel";
  s->g.codes = (child_codes_t){ .stopped = "ctrl.stopped", .unusable = "ctrl.unusable" };
  s->g.ops = &k_ops;
  s->g.n = 2;
  s->g.prog[SERVE] = &s->prog[SERVE];
  s->g.prog[TX] = &s->prog[TX];
  s->g.stop_ms = CTRL_STOP_MS;
  s->g.ctx = s;
}
