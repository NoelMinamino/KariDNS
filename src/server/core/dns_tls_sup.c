/* dns_tls_sup.c - see dns_tls_sup.h */
#include "dns_tls_sup.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/capsicum.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include "dns_log.h"
#include "dns_priv_sandbox.h"
#include "dns_server_internal.h"
#include "dns_utils.h"
#include "dns_wire.h"
#include "tls_ring.h"
#include "tls_sysca.h"

#ifdef KARIDNS_UNIT_TEST
const char *g_tls_test_ca[2] = { TLS_SYSTEM_CA, TLS_SYSTEM_CA_DIR };
#define SYSTEM_CA g_tls_test_ca[0]
#define SYSTEM_CA_DIR g_tls_test_ca[1]
#else
#define SYSTEM_CA TLS_SYSTEM_CA
#define SYSTEM_CA_DIR TLS_SYSTEM_CA_DIR
#endif

#define TLS_SUP_RETRY_MS 60000             /* the files of a listener without a certificate are tried this often */
#define TLS_SUP_CLOSED_MS 10000            /* ... and a listener that could not be opened after a crash */
#define TLS_CHAN_ROOM (512 * 256)          /* of the channel: about 512 connections that karidns-tls has not taken yet (a datagram with a descriptor counts about 100 octets) */
#define TLS_SUP_STOP_MS 10000              /* (the messages on their way get that long) */
#define TLS_AS_MAX (512ull << 20)
#define TLS_NICE 10                        /* no limit: with any nice it gets a whole CPU when it wants one, and a server that has none to spare loses UDP beside a flood of handshakes.  With one CPU and
                                            * 40,000 UDP queries/s the p99 is 0.1 ms beside a flood, and 1 ms without this */

_Static_assert(KARIDNS_TLS_LISTEN_MAX <= TLS_MSG_LISTENERS_MAX, "a listener is a bit of tls_ctx_msg_t.listeners");
_Static_assert(KARIDNS_TLS_NAME_MAX < sizeof(((tls_ctx_msg_t *)0)->name) && KARIDNS_TLS_CIPHERS_MAX < sizeof(((tls_ctx_msg_t *)0)->ciphers), "the texts fit");
_Static_assert((int)TLS_PROTO_1_2 == (int)TLS_MSG_PROTO_1_2 && (int)TLS_PROTO_1_3 == (int)TLS_MSG_PROTO_1_3, "one set of protocol bits");
_Static_assert((int)TLS_V_UNSET == (int)TLS_CHECK_UNSET && (int)TLS_V_NONE == (int)TLS_CHECK_NONE && (int)TLS_V_CA_NAME == (int)TLS_CHECK_CA_NAME && (int)TLS_V_CA_ADDR == (int)TLS_CHECK_CA_ADDR &&
               (int)TLS_V_SYSTEM_NAME == (int)TLS_CHECK_SYSTEM_NAME, "one set of ways to check a peer");
_Static_assert(KARIDNS_TLS_PROFILES_MAX <= 32, "a profile is a bit of tls_ctx_msg_t.listeners");

static const char *const k_file_name[3] = { "cert-file", "key-file", "ca-file" };

static bool client(const tls_sup_t *s) { return s->e == &g_tls_cli; }

static void close_fd(int *fd) {
  if (*fd >= 0) close(*fd);
  *fd = -1;
}

static const char *exit_text(int code) {
  switch (code) {
    case TLS_EXIT_USAGE: return "it does not know the arguments of this server: the program on disk is of another version; restart the server";
    case TLS_EXIT_LAYOUT: return "it was built for another version of this server: restart the server";
    case TLS_EXIT_LINK: return "the server broke the rules of the link to it";
    case TLS_EXIT_CERT: return "a tls statement cannot be used";
    default: return NULL;
  }
}

/* ---- the profiles ---- */

/* The message of a tls statement for karidns-tls, without its files */
static void profile_msg(tls_ctx_msg_t *m, const tls_profile_t *t, uint32_t listeners, uint32_t seq) {
  memset(m, 0, sizeof(*m));
  m->magic = TLS_MSG_MAGIC;
  m->type = TLS_MSG_CTX;
  m->listeners = listeners;
  m->seq = seq;
  m->protocols = t->protocols;
  m->prefer_server_ciphers = t->prefer_server_ciphers;
  m->session_tickets = !t->session_tickets_set || t->session_tickets;
  m->ca_path = t->ca_file ? calc_fnv1a_str(t->ca_file) : 0;
  snprintf(m->name, sizeof(m->name), "%s", t->name);
  snprintf(m->ciphers, sizeof(m->ciphers), "%s", t->ciphers ? t->ciphers : "");
  snprintf(m->cipher_suites, sizeof(m->cipher_suites), "%s", t->cipher_suites ? t->cipher_suites : "");
}

/* One more profile for karidns-tls, with the files that it needs */
static tls_ctx_msg_t *profile_add(tls_sup_t *s, const tls_profile_t *t, uint32_t bits, const char *ca) {
  tls_sup_profile_t *const q = &s->prof[s->nprof++];
  const char *const f[3] = { t->cert_file, t->key_file, ca };
  memset(q, 0, sizeof(*q));
  profile_msg(&q->m, t, bits, s->reread.loaded);      /* (its number is kept with the profile: a later reload that cannot be read is answered, and these files are not those of its number) */
  for (int i = 0; i < 3; i++) {
    if (!f[i]) continue;
    q->m.files |= (uint8_t)(1u << i);      /* TLS_FILE_* */
    snprintf(q->file[i], sizeof(q->file[i]), "%s", f[i]);
  }
  return &q->m;
}

/* Those that primaries and NOTIFY targets name.  What is to be checked goes with each: karidns-tls does not conclude it from the files that come */
static void peer_profiles_from(tls_sup_t *s, const server_config_t *cfg) {
  bool any;
  const uint32_t used = tls_peer_profiles(cfg, &any);
  for (int p = 0; p < cfg->tls_profile_count && p < KARIDNS_TLS_PROFILES_MAX; p++) {
    const tls_profile_t *const t = &cfg->tls_profiles[p];
    if (!(used & 1u << p)) continue;
    const tls_verify_t v = tls_verify_of(cfg, t->name);
    tls_ctx_msg_t *const m = profile_add(s, t, 1u << p, v == TLS_V_SYSTEM_NAME ? SYSTEM_CA : t->ca_file);
    m->check = (uint8_t)v;
    snprintf(m->host, sizeof(m->host), "%s", t->remote_hostname ? t->remote_hostname : "");
  }
}

/* The profiles that the bound listeners use in cfg.  A listener that cfg does not have any more is in none: it keeps its certificate until the restart that removes it */
static void profiles_from(tls_sup_t *s, const server_config_t *cfg) {
  s->nprof = 0;
  if (client(s)) {
    s->down = 0;
    peer_profiles_from(s, cfg);
    return;
  }
  s->idle_ms = cfg_tls_idle_ms(cfg);
  s->initial_ms = cfg_tls_initial_ms(cfg);
  s->handshake_ms = cfg_tls_handshake_ms(cfg);
  s->share = cfg_tls_handshake_share(cfg);
  for (int p = 0; p < cfg->tls_profile_count && p < KARIDNS_TLS_PROFILES_MAX; p++) {
    const tls_profile_t *t = &cfg->tls_profiles[p];
    uint32_t bits = 0;
    for (int l = 0; l < s->nlisten; l++)
      for (int i = 0; i < cfg->tls_listen_count; i++) {
        const tls_listen_t *n = &cfg->tls_listen[i];
        if (n->profile == p && listen_addr_same(&n->a, &s->addr[l])) bits |= 1u << l;
      }
    if (!bits || !t->cert_file || !t->key_file) continue;
    (void)profile_add(s, t, bits, t->ca_file);
  }
}

/* The CAs of the system from their directory, as a file in memory: karidns-tls reads it like the other one.  -1: *bad */
static int system_cas(const char **bad) {
  size_t len, done = 0;
  char *const txt = tls_sysca_read(SYSTEM_CA_DIR, &len, bad);
  if (!txt) return -1;
  int fd = memfd_create("the CAs of the system", MFD_CLOEXEC);
  for (ssize_t n; fd >= 0 && done < len && (n = write(fd, txt + done, len - done)) > 0;) done += (size_t)n;
  if (done < len || lseek(fd, 0, SEEK_SET) != 0) {
    *bad = strerror(errno);
    close_fd(&fd);
  }
  free(txt);
  return fd;
}

/* The files of a profile, to be read and nothing else.  The number of them, or -1 with err */
static int profile_open(const tls_sup_profile_t *q, int fds[3], char *err, size_t errlen) {
  int n = 0;
  for (int i = 0; i < 3; i++) {
    if (!(q->m.files & 1u << i)) continue;
    struct stat st;
    cap_rights_t r;
    const char *bad = NULL, *dir = "";
    const bool sys = i == 2 && q->m.check == TLS_CHECK_SYSTEM_NAME;
    /* (O_NONBLOCK: a FIFO of that name does not stop the manager) */
    fds[n] = open(q->file[i], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fds[n] < 0 && errno == ENOENT && sys) {
      fds[n] = system_cas(&bad);
      if (fds[n] < 0) dir = "' does not exist, and '" ;
    } else if (fds[n] < 0 || fstat(fds[n], &st) != 0) bad = strerror(errno);
    else if (!S_ISREG(st.st_mode)) bad = "not a regular file";
    cap_rights_init(&r, CAP_READ);
    if (!bad && !limit_fd_rights(fds[n], &r, "TLS file")) bad = "its descriptor cannot be limited to reading";
    if (!bad) {
      n++;
      continue;
    }
    snprintf(err, errlen, "tls '%s': %s '%s%s%s': %s%s", q->m.name, sys ? "the CAs of the system" : k_file_name[i], q->file[i], dir, *dir ? SYSTEM_CA_DIR : "", bad,
             sys ? " (write a ca-file, or see certctl(8))" : "");
    close_fd(&fds[n]);
    while (n > 0) close(fds[--n]);
    return -1;
  }
  return n;
}

/* One message for karidns-tls.  false: it does not take it now.  Without this set the certificates of before would stay in use until the next reload, so all of it is sent again in a second, from the copy
 * that we have: the configuration file is read once for each reload */
static bool hand_over(tls_sup_t *s, const tls_ctx_msg_t *m, const int *fds, int n) {
  if (child_send_fds(s->ctl_fd, m, sizeof(*m), fds, n)) return true;
  if (!s->again) syslog(LOG_ERR, "[TLS] (tls.cert.refused) the certificates cannot be handed to karidns-tls: %m; they are sent again every second");
  s->again = true;
  return false;
}

/* What karidns-tls has to load for these listeners, and the end of the set.  refused: tls statements that failed before this.  once_more: the set that it did not take (files that cannot be opened
 * have been said) */
static void send_profiles(tls_sup_t *s, uint32_t listeners, uint32_t refused, bool once_more) {
  char err[KARIDNS_DB_PATH_MAX + 300];
  if (s->ctl_fd < 0) return;
  s->retry_ms = dns_mono_ms();
  s->again_listeners = listeners;
  s->again_refused = refused;
  for (int i = 0; i < s->nprof; i++) {
    int fds[3];
    if (!(s->prof[i].m.listeners & listeners)) continue;
    const int n = profile_open(&s->prof[i], fds, err, sizeof(err));
    if (n < 0) {
      if (!once_more) {
        atomic_fetch_add_explicit(&s->e->shm->reload_errors, 1, memory_order_relaxed);
        syslog(LOG_ERR, "[TLS] (tls.cert.refused) %s; %s", err, client(s) ? "what was loaded before from the same place, if anything was, stays in use" : "the certificate in use, if there is one, stays");
      }
      if (client(s)) {                     /* (it has to know the statement: which peers cannot be reached, and why, is said for each of them.  It counts this one as refused) */
        tls_ctx_msg_t none = s->prof[i].m;
        none.missing = 1;
        if (!hand_over(s, &none, NULL, 0)) return;
        continue;
      }
      refused++;
      continue;
    }
    const bool sent = hand_over(s, &s->prof[i].m, fds, n);
    for (int k = 0; k < n; k++) close(fds[k]);
    if (!sent) return;                     /* (no end of the set: it answers the reload) */
  }
  tls_ctx_msg_t end;
  memset(&end, 0, sizeof(end));
  end.magic = TLS_MSG_MAGIC;
  end.type = TLS_MSG_COMMIT;
  end.seq = s->reread.loaded;
  for (int i = 0; client(s) && i < s->nprof; i++) end.listeners |= s->prof[i].m.listeners;
  end.refused = refused;
  end.idle_ms = s->idle_ms;
  end.initial_ms = s->initial_ms;
  end.handshake_ms = s->handshake_ms;
  end.handshake_share = s->share;
  if (hand_over(s, &end, NULL, 0)) s->again = false;
}

/* The Backend has taken a new configuration: read the same file, and hand over the certificates it names */
static void reload(tls_sup_t *s) {
  server_config_t *c = child_config_read(s->config_path, "[TLS]");
  if (!c) {
    send_profiles(s, s->again ? s->again_listeners : 0, 1, false);      /* (what waits is not forgotten: its files can be new ones under the old names) */
    return;
  }
  profiles_from(s, c);
  send_profiles(s, UINT32_MAX, 0, false);
  free_server_config_fields(c);
  free(c);
}

/* A listener without a certificate closes every connection.  That is how karidns-tls starts when the files are no good (after a crash too, although the one before had a good
 * certificate in memory), and nobody would reload once they are repaired: so they are tried again.  The bits are karidns-tls's word: a false one costs a try a minute, and a
 * line a second at most */
static void check_down(tls_sup_t *s) {
  uint32_t mine = 0;
  const int64_t now = dns_mono_ms();
  if (!child_group_running(&s->g) || (s->down_ms != 0 && now - s->down_ms < 1000)) return;
  /* (the bits of the client role are places in the configuration: those of the set before are not looked at) */
  if (client(s) && atomic_load_explicit(&s->e->shm->set_seq, memory_order_acquire) != s->reread.loaded) return;
  s->down_ms = now;
  for (int i = 0; i < s->nprof; i++) mine |= s->prof[i].m.listeners;      /* (one that the configuration does not have any more gets no certificate: a reload has said so) */
  const uint32_t down = atomic_load_explicit(&s->e->shm->listeners_down, memory_order_relaxed) & mine;
  for (int i = 0; client(s) && i < s->nprof; i++) {
    const tls_ctx_msg_t *const m = &s->prof[i].m;
    if ((down & m->listeners) && !(s->down & m->listeners))
      syslog(LOG_ERR, "[TLS] (tls.cert.none) tls '%s' cannot be used: no zone comes from the primaries that name it, and no NOTIFY goes to such targets.  Its files are tried again every %d s (or repair them "
             "and reload)", m->name, s->retry_every_ms / 1000);
    else if (!(down & m->listeners) && (s->down & m->listeners)) syslog(LOG_NOTICE, "[TLS] tls '%s' can be used again", m->name);
  }
  for (int l = 0; l < s->nlisten; l++) {
    const uint32_t b = 1u << l;
    if ((down & b) && !(s->down & b))
      syslog(LOG_CRIT, "[TLS] (tls.cert.none) the listener %s#%d has no usable certificate: it closes every connection.  The files are tried again every %d s (or repair them and reload)", s->addr[l].text,
             (int)s->addr[l].port, s->retry_every_ms / 1000);
    else if (!(down & b) && (s->down & b))
      syslog(LOG_NOTICE, "[TLS] the listener %s#%d has a certificate again", s->addr[l].text, (int)s->addr[l].port);
  }
  s->down = down;
  if (down && !s->again && now - s->retry_ms >= s->retry_every_ms) send_profiles(s, down, 0, false);
}

/* ---- the link ---- */

static void link_close(tls_sup_t *s) {
  close_fd(&s->link.mem);
  close_fd(&s->link.bell_b);
  close_fd(&s->link.bell_t);
  close_fd(&s->link.chan[0]);
  close_fd(&s->link.chan[1]);
  for (uint32_t i = 0; i < TLS_PEER_PLACES; i++) close_fd(&s->link.xbell[i]);
}

/* A new link: the memory cannot change its size any more, not even by a descriptor with all rights (a mapping of pages that are gone is a SIGBUS); a bell never holds up the one who rings:
 * its peer can fill the counter, and nobody has the right to take EFD_NONBLOCK away.  (The client role does not ring bell_b: one form for both.)  false: errno */
static bool link_make(tls_sup_t *s) {
  s->link.mem = memfd_create("karidns-tls link", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  s->link.bell_b = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  s->link.bell_t = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  bool all = true;
  for (uint32_t i = 0; all && i < s->e->n; i++) all = (s->link.xbell[i] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)) >= 0;
  if (all && s->link.mem >= 0 && s->link.bell_b >= 0 && s->link.bell_t >= 0 && ftruncate(s->link.mem, (off_t)s->e->size) == 0 &&
      fcntl(s->link.mem, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) == 0 && child_dgram_pair(s->link.chan, TLS_CHAN_ROOM)) return true;
  const int e = errno;
  link_close(s);
  errno = e;
  return false;
}

/* The Backend's part of the link goes to it, each descriptor with the rights that it needs */
static void link_hand(tls_sup_t *s) {
  cap_rights_t map, event, write, send;
  int fds[TLS_LINK_FDS_MAX];
  cap_rights_init(&map, CAP_MMAP_RW);
  cap_rights_init(&event, CAP_EVENT);
  cap_rights_init(&write, CAP_WRITE);
  cap_rights_init(&send, CAP_SEND);
  fds[TLS_LINK_MEM] = s->link.mem;
  fds[TLS_LINK_BELL] = s->link.bell_b;
  fds[TLS_LINK_PEER_BELL] = s->link.bell_t;
  fds[TLS_LINK_CHAN] = s->link.chan[0];
  bool ok = limit_fd_rights(s->link.mem, &map, "TLS link") && limit_fd_rights(s->link.bell_b, &event, "TLS bell") && limit_fd_rights(s->link.bell_t, &write, "TLS bell") &&
            limit_fd_rights(s->link.chan[0], &send, "TLS channel");
  for (uint32_t i = 0; ok && i < s->e->n; i++) ok = limit_fd_rights(fds[TLS_LINK_XBELL + (int)i] = s->link.xbell[i], &event, "TLS bell");
  if (!ok) {
    link_close(s);
    child_group_kill(&s->g, "the rights of its link cannot be limited");
    return;
  }
  const tls_ctl_msg_t m = { TLS_CTL_MAGIC, TLS_CTL_LINK, s->epoch, 0 };
  s->link.mem = s->link.bell_b = s->link.bell_t = s->link.chan[0] = -1;      /* (child_group_hand() has them now, whatever comes of it) */
  for (uint32_t i = 0; i < TLS_PEER_PLACES; i++) s->link.xbell[i] = -1;
  s->down_owed = 0;                        /* (a newer link says that the one before is over) */
  (void)child_group_hand(&s->g, s->be_fd, &m, sizeof(m), fds, TLS_LINK_XBELL + (int)s->e->n);
}

/* The Backend hears that karidns-tls is gone.  A full socket: again in the next turn */
static void say_down(tls_sup_t *s) {
  const tls_ctl_msg_t m = { TLS_CTL_MAGIC, TLS_CTL_DOWN, s->down_owed, 0 };
  if (s->down_owed && (child_send_fds(s->be_fd, &m, sizeof(m), NULL, 0) || (errno != EAGAIN && errno != EWOULDBLOCK && errno != ENOBUFS))) s->down_owed = 0;
}

/* The Backend says that link `epoch` (0: the present one) is of no use.  It says so once a second until the link is gone, so a lost message does not matter */
static void link_bad(tls_sup_t *s, uint32_t epoch, uint32_t why) {
  char text[200];
  if ((epoch != 0 && epoch != s->epoch) || !child_group_running(&s->g)) return;
  if (why == TLS_LINK_LOST) snprintf(text, sizeof(text), "%s", tls_broken_text(TLS_LINK_LOST));
  else snprintf(text, sizeof(text), "it broke the rules of its link to the server (%s)", tls_broken_text((tls_broken_t)why));
  s->bad_why = why;
  child_group_kill(&s->g, text);
}

/* For `karictl status` */
static void down_because(const tls_sup_t *s, karidns_tls_down_t why, uint32_t detail) {
  atomic_store_explicit(&s->e->shm->down_detail, detail, memory_order_relaxed);
  atomic_store_explicit(&s->e->shm->down_why, why, memory_order_relaxed);
}

/* ---- the start of the server ---- */

/* A listener as the workers' TCP listeners are (dns_server_core.c worker_thread_func()), but one for the whole Backend.  -1: errno */
static int listener_open(const tls_sup_t *s, int i, bool verbose) {
  const listen_addr_t *const la = &s->addr[i];
  struct sockaddr_storage ss;
  const int one = 1;
  socklen_t sl;
  memset(&ss, 0, sizeof(ss));
  if (la->family == AF_INET) {
    struct sockaddr_in *a = (struct sockaddr_in *)(void *)&ss;
    a->sin_family = AF_INET;
    a->sin_port = htons(la->port);
    memcpy(&a->sin_addr, la->addr, 4);
    sl = sizeof(*a);
  } else {
    struct sockaddr_in6 *a = (struct sockaddr_in6 *)(void *)&ss;
    a->sin6_family = AF_INET6;
    a->sin6_port = htons(la->port);
    memcpy(&a->sin6_addr, la->addr, 16);
    sl = sizeof(*a);
  }
  const int fd = socket(la->family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) return -1;
  (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));      /* (an accepted socket takes it over: nobody has the right to set an option on one) */
  if (la->family == AF_INET6) (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
  /* A client's socket takes this over: its last close() resets the connection.  Without it the kernel keeps what a client did not read, for as long as the client likes, and tls-clients does not count
   * it.  karidns-tls waits before the close() of a connection that ends well (tls_proxy.c, client_close()) */
  const struct linger cut = { 1, 0 };
  (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, &cut, sizeof(cut));
  if (s->start_cfg) {
    apply_tcp_listen_opts(fd, s->start_cfg, verbose);      /* tcp-receive-buffer, tcp-send-buffer: a client's socket takes them over */
  } else {
    if (s->bufs[0] > 0) (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &s->bufs[0], sizeof(int));
    if (s->bufs[1] > 0) (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &s->bufs[1], sizeof(int));
  }
  if (bind(fd, (struct sockaddr *)&ss, sl) == 0 && listen(fd, 1024) == 0) return fd;
  const int e = errno;
  close(fd);
  errno = e;
  return -1;
}

static void listeners_close(void) {
  for (int i = 0; i < KARIDNS_TLS_LISTEN_MAX; i++) close_fd(&g_tls_listen_fd[i]);
}

static bool listeners_open(tls_sup_t *s, bool verbose, char *err, size_t errlen) {
  for (int i = 0; i < s->nlisten; i++) {
    g_tls_listen_fd[i] = listener_open(s, i, verbose && i == 0);
    if (g_tls_listen_fd[i] >= 0) continue;
    if (s->restarted) {
      syslog(LOG_CRIT, "[TLS] (tls.listener.closed) the server is back after the crash, but the listener %s#%d for DNS over TLS cannot be opened: %m.  It is tried again every %d s", s->addr[i].text,
             (int)s->addr[i].port, s->closed_every_ms / 1000);
      s->closed |= 1u << i;
      s->closed_ms = dns_mono_ms();
      atomic_fetch_add_explicit(&g_tls_listen_closed, 1, memory_order_relaxed);
      continue;
    }
    snprintf(err, errlen, "cannot listen on TCP port %d on %s for DNS over TLS: %s", (int)s->addr[i].port, s->addr[i].text, strerror(errno));
    listeners_close();
    return false;
  }
  return true;
}

/* What the Backend may do with a listener.  A client's socket takes over the rights of its listener: no CAP_SETSOCKOPT and no CAP_FCNTL, so whoever gets it can neither change its options nor make it
 * blocking */
static const cap_rights_t *listener_rights(void) {
  static cap_rights_t r;
  return cap_rights_init(&r, CAP_ACCEPT, CAP_EVENT, CAP_READ, CAP_WRITE, CAP_SHUTDOWN, CAP_GETPEERNAME, CAP_GETSOCKNAME, CAP_GETSOCKOPT);
}

/* The listeners that are missing since the start after a crash.  One that has gone to the Backend and has not been confirmed yet is still in use, so it is not opened twice */
static void closed_again(tls_sup_t *s) {
  const int64_t now = dns_mono_ms();
  if (!s->closed || now - s->closed_ms < s->closed_every_ms) return;
  s->closed_ms = now;
  for (int i = 0; i < s->nlisten; i++) {
    if (!(s->closed & 1u << i)) continue;
    const int fd = listener_open(s, i, false);
    if (fd < 0) continue;
    const tls_ctl_msg_t m = { TLS_CTL_MAGIC, TLS_CTL_LISTENER, (uint32_t)i, 0 };
    if (limit_fd_rights(fd, listener_rights(), "TLS listener")) (void)child_send_fds(s->be_fd, &m, sizeof(m), &fd, 1);      /* (a full socket: the next time) */
    close(fd);
  }
}

static void closed_came(tls_sup_t *s, uint32_t i) {
  if (i >= (uint32_t)s->nlisten || !(s->closed & 1u << i)) return;
  s->closed &= ~(1u << i);
  syslog(LOG_NOTICE, "[TLS] the listener %s#%d is open again", s->addr[i].text, (int)s->addr[i].port);
}

/* The descriptors that a program of ours can have: the hard limit and that of the system (setrlimit() says nothing when it gives less) */
static unsigned long fds_allowed(void) {
  struct rlimit rl;
  int n = 0;
  size_t len = sizeof(n);
  unsigned long most = getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_max != RLIM_INFINITY ? (unsigned long)rl.rlim_max : ULONG_MAX;
  if (sysctlbyname("kern.maxfilesperproc", &n, &len, NULL, 0) == 0 && n > 0 && (unsigned long)n < most) most = (unsigned long)n;
  return most;
}

/* tls-clients, or fewer when karidns-tls cannot have a descriptor for each: with a full table it could not even say which client it has to turn away */
static unsigned clients_possible(unsigned want) {
  const unsigned long most = fds_allowed();
  if (most >= (unsigned long)want + TLS_FDS_BESIDE) return want;
  const unsigned n = most > TLS_FDS_BESIDE ? (unsigned)(most - TLS_FDS_BESIDE) : 1;
  syslog(LOG_WARNING, "[TLS] (tls.clients.limited) at most %u clients at a time over TLS, not the %u of tls-clients: karidns-tls needs %u open files for those, and the limit is %lu (limits(1), login.conf "
         "openfiles; kern.maxfilesperproc)", n, want, want + TLS_FDS_BESIDE, most);
  return n;
}

#define TLS_CHECK_MS 20000                 /* (some 30 ms; a file system or a host that is slow) */

/* Can a server use the certificates of these statements, and the ciphers of those that no listener uses?  Before the first start only (BIND 9.20 refuses it too): later the server lives without them.
 * karidns-tls says it, as the user and with the limits and the sandbox that it has later: no process of karidns reads a private key.  false: err */
static bool certificates_usable(tls_sup_t *s, const server_config_t *cfg, char *err, size_t errlen) {
  static child_start_t st;
  static cap_rights_t in, out;
  char said[500];
  int c[2], n = 0;
  if (!child_dgram_pair(c, (int)(sizeof(tls_ctx_msg_t) + 512) * (KARIDNS_TLS_PROFILES_MAX + 1) * 2)) {
    snprintf(err, errlen, "no descriptors for karidns-tls: %s", strerror(errno));
    return false;
  }
  bool ok = true;
  for (int i = 0; ok && i < s->nprof; i++, n++) {
    int fds[3];
    const int k = profile_open(&s->prof[i], fds, err, errlen);
    ok = k > 0;
    if (ok && !child_send_fds(c[0], &s->prof[i].m, sizeof(s->prof[i].m), fds, k)) {
      snprintf(err, errlen, "tls '%s': its files cannot be handed to karidns-tls: %s", s->prof[i].m.name, strerror(errno));
      ok = false;
    }
    for (int j = 0; j < k; j++) close(fds[j]);
  }
  tls_ctx_msg_t m;
  for (int p = 0; ok && p < cfg->tls_profile_count && p < KARIDNS_TLS_PROFILES_MAX; p++) {
    const tls_profile_t *const t = &cfg->tls_profiles[p];
    bool used = false;
    for (int i = 0; i < s->nprof; i++) used = used || strcasecmp(s->prof[i].m.name, t->name) == 0;
    if (used || (!t->ciphers && !t->cipher_suites)) continue;
    profile_msg(&m, t, 0, 0);
    ok = child_send_fds(c[0], &m, sizeof(m), NULL, 0);
    if (!ok) snprintf(err, errlen, "tls '%s': cannot be handed to karidns-tls: %s", t->name, strerror(errno));
    n++;
  }
  memset(&m, 0, sizeof(m));
  m.magic = TLS_MSG_MAGIC;
  m.type = TLS_MSG_COMMIT;
  if (ok && n > 0) {
    memset(&st, 0, sizeof(st));
    cap_rights_init(&in, CAP_READ);
    cap_rights_init(&out, CAP_WRITE);
    st.log_rights = &out;
    child_fd(&st, c[1], &in);
    child_arg(&st, "--link");
    child_arg(&st, "%u", TLS_LAYOUT);
    child_arg(&st, "--role");
    child_arg(&st, "check");
    const int rc = child_send_fds(c[0], &m, sizeof(m), NULL, 0) ? child_group_once(&s->g, &st, TLS_CHECK_MS, said, sizeof(said)) : -1;
    ok = rc == 0;
    const char *const what = rc > 0 ? exit_text(rc) : NULL;
    if (rc == TLS_EXIT_CERT) snprintf(err, errlen, "%s", said);
    else if (!ok) snprintf(err, errlen, "karidns-tls cannot check the certificates: %s", what ? what : said);
  }
  close(c[0]);
  close(c[1]);
  return ok;
}

static bool h_init(child_group_t *g, const child_env_t *env, char *err, size_t errlen) {
  tls_sup_t *const s = g->ctx;
  const server_config_t *const cfg = env->cfg;
  bool peers = false;
  if (client(s)) (void)tls_peer_profiles(cfg, &peers);
  if (client(s) && !peers) return true;    /* (one that comes with a reload needs a restart: the descriptors of the Backend are made at the start) */
  if (!client(s) && cfg->tls_listen_count == 0) {      /* (nothing of karidns-tls is needed: without the program the ciphers of a statement that nobody uses are not looked at) */
    g->id[0] = env->run_id;
    if (env->restarted || snprintf(g->path[0], sizeof(g->path[0]), "%s", cfg_tls_proxy_path(cfg)) >= (int)sizeof(g->path[0])) return true;
    char no[300];
    return !child_group_check(g, no, sizeof(no)) || certificates_usable(s, cfg, err, errlen);
  }
  if (!client(s)) {
    s->nlisten = cfg->tls_listen_count;
    for (int i = 0; i < s->nlisten; i++) g_tls_listen_addr[i] = s->addr[i] = cfg->tls_listen[i].a;
    s->max_clients = g_tls_max_clients = clients_possible(cfg_tls_clients(cfg));
    s->prog.lim.nofile.v = s->max_clients + TLS_FDS_BESIDE;
  }
  g->id[0] = env->run_id;
  if (snprintf(g->path[0], sizeof(g->path[0]), "%s", cfg_tls_proxy_path(cfg)) >= (int)sizeof(g->path[0]) ||
      snprintf(s->config_path, sizeof(s->config_path), "%s", env->config_path ? env->config_path : "") >= (int)sizeof(s->config_path)) {
    snprintf(err, errlen, "tls-proxy-path or the path of the configuration file is too long");
    return false;
  }
  if (!env->restarted && !child_group_check(g, err, errlen)) return false;      /* (a server that was there and crashed comes up in any case; group_start() says it again) */
  s->prof = calloc(KARIDNS_TLS_PROFILES_MAX, sizeof(*s->prof));
  if (!s->prof) {
    snprintf(err, errlen, "out of memory");
    return false;
  }
  profiles_from(s, cfg);
  if (client(s)) {                         /* (its files are not looked at before the start: one that is missing stops the zones that need it, and check_down() says so) */
    g->enabled = true;
    return true;
  }
  bool ok = env->restarted || certificates_usable(s, cfg, err, errlen);      /* (the same: check_down() says what is missing) */
  s->start_cfg = cfg;
  s->bufs[0] = cfg_tcp_rcvbuf(cfg);
  s->bufs[1] = cfg_tcp_sndbuf(cfg);
  if (ok && !env->restarted) ok = listeners_open(s, false, err, errlen);   /* (tried now, where the terminal still sees the reason; opened for good by h_open(), after the broker is forked) */
  listeners_close();
  if (!ok) {
    tls_sup_free(s);
    return false;
  }
  g->enabled = true;
  return true;
}

/* A server that restart-on-crash starts again: what is not there for DNS over TLS must not keep UDP and TCP down.  (Without plain listeners there is nothing else to serve: refused as ever) */
static bool start_without(tls_sup_t *s, const char *err) {
  if (!s->e->may_miss) return false;
  tls_sup_free(s);
  tls_off(s->e, err);
  return true;
}

static bool h_init_or_without(child_group_t *g, const child_env_t *env, char *err, size_t errlen) {
  tls_sup_t *const s = g->ctx;
  atomic_store(&s->e->off, false);
  if (!client(s)) atomic_store(&g_tls_listen_closed, 0);
  s->restarted = env->restarted;
  s->e->may_miss = env->restarted && (client(s) || env->cfg->listen_count > 0);
  return h_init(g, env, err, errlen) || start_without(s, err);
}

static bool h_open(child_group_t *g, char *err, size_t errlen) {
  tls_sup_t *const s = g->ctx;
  const bool open = listeners_open(s, true, err, errlen);
  s->start_cfg = NULL;
  if (!open) return false;
  s->shm_fd = shm_open(SHM_ANON, O_RDWR | O_CLOEXEC, 0600);
  void *m = MAP_FAILED;
  if (s->shm_fd >= 0 && ftruncate(s->shm_fd, (off_t)sizeof(tls_shm_t)) == 0) m = mmap(NULL, sizeof(tls_shm_t), PROT_READ | PROT_WRITE, MAP_SHARED, s->shm_fd, 0);
  if (m == MAP_FAILED) {
    snprintf(err, errlen, "cannot make the counters of karidns-tls: %s", strerror(errno));
    return false;
  }
  s->e->shm = m;                           /* (zero filled) */
  cap_rights_t r;
  cap_rights_init(&r, CAP_MMAP_RW);
  int q[2];
  if (!limit_fd_rights(s->shm_fd, &r, "TLS counters")) {
    snprintf(err, errlen, "cannot limit the counters of karidns-tls: %s", strerror(errno));
    return false;
  }
  if (pipe2(q, O_CLOEXEC | O_NONBLOCK) != 0) {          /* (the rule of dns_child_sup.h: the Backend sends to the manager here) */
    snprintf(err, errlen, "cannot make the pipe for the reloads of the certificates: %s", strerror(errno));
    return false;
  }
  s->req_fd = q[0];
  s->e->req_fd = q[1];
  int c[2];
  if (!child_dgram_pair(c, 8 * (int)sizeof(tls_ctl_msg_t) + 4096)) {
    snprintf(err, errlen, "cannot make the socket pair for the links to karidns-tls: %s", strerror(errno));
    return false;
  }
  s->be_fd = c[0];
  s->e->ctl_fd = c[1];
  s->e->wanted = true;
  return true;
}

static bool h_open_or_without(child_group_t *g, char *err, size_t errlen) { return h_open(g, err, errlen) || start_without(g->ctx, err); }

static void h_after_fork_manager(child_group_t *g) {
  const tls_sup_t *const s = g->ctx;
  if (!client(s)) listeners_close();
  close_fd(&s->e->req_fd);
  close_fd(&s->e->ctl_fd);
  if (!child_fd_sigio(s->req_fd)) syslog(LOG_WARNING, "[TLS] Cannot arm SIGIO: %m; a reload of the certificates waits for the next poll");
}

static void h_close_in_child(child_group_t *g, child_role_t role) {
  tls_sup_t *const s = g->ctx;
  close_fd(&s->shm_fd);
  close_fd(&s->req_fd);
  close_fd(&s->ctl_fd);
  close_fd(&s->ctl_theirs);
  close_fd(&s->be_fd);
  link_close(s);
  if (role == CHILD_ROLE_BACKEND) {
    /* Each that cannot be limited is closed (said there): a listener that is not served, and without the others no DNS over TLS at all */
    cap_rights_t w, in;
    cap_rights_init(&w, CAP_WRITE);
    cap_rights_init(&in, CAP_RECV, CAP_EVENT);
    if (s->e->req_fd >= 0 && !limit_fd_rights(s->e->req_fd, &w, "TLS requests")) close_fd(&s->e->req_fd);
    if (s->e->ctl_fd >= 0 && !limit_fd_rights(s->e->ctl_fd, &in, "TLS links")) close_fd(&s->e->ctl_fd);
    for (int i = 0; i < KARIDNS_TLS_LISTEN_MAX && !client(s); i++)
      if (g_tls_listen_fd[i] >= 0 && !limit_fd_rights(g_tls_listen_fd[i], listener_rights(), "TLS listener")) close_fd(&g_tls_listen_fd[i]);
    return;
  }
  if (!client(s)) listeners_close();
  close_fd(&s->e->req_fd);
  close_fd(&s->e->ctl_fd);
}

/* ---- karidns-tls ---- */

/* The descriptors karidns-tls expects (karidns_tls.c): 3 the certificates, 4 the counters, 5 the memory of the link, 6 the channel, 7 the bell that wakes it, 8 the one that wakes the Backend, and from
 * 9 on those that wake the transfer threads, tls_end_t.n of them.  --role client has the same, without listeners: from 9 on the bells of its places */
static bool h_prepare(child_group_t *g, child_start_t *st, char *err, size_t errlen) {
  tls_sup_t *const s = g->ctx;
  int ctl[2];
  static cap_rights_t in, map, out, event;
  if (!link_make(s) || !child_dgram_pair(ctl, (int)(sizeof(tls_ctx_msg_t) + 512) * (KARIDNS_TLS_PROFILES_MAX + 1) * 2)) {
    snprintf(err, errlen, "no descriptors: %s", strerror(errno));
    link_close(s);
    return false;
  }
  s->ctl_fd = ctl[0];
  s->ctl_theirs = ctl[1];
  cap_rights_init(&in, CAP_READ, CAP_EVENT);
  cap_rights_init(&map, CAP_MMAP_RW);
  cap_rights_init(&out, CAP_WRITE);
  cap_rights_init(&event, CAP_EVENT);
  st->log_rights = &out;
  /* layout: begin */
  child_fd(st, s->ctl_theirs, &in);
  child_fd(st, s->shm_fd, &map);
  child_fd(st, s->link.mem, &map);
  child_fd(st, s->link.chan[1], &in);
  child_fd(st, s->link.bell_t, &event);
  child_fd(st, s->link.bell_b, &out);
  for (uint32_t i = 0; i < s->e->n; i++) child_fd(st, s->link.xbell[i], &out);
  child_arg(st, "--link");
  child_arg(st, "%u", TLS_LAYOUT);
  child_arg(st, "--role");
  child_arg(st, client(s) ? "client" : "server");
  if (!client(s)) {
    child_arg(st, "--listeners");
    child_arg(st, "%d", s->nlisten);
    child_arg(st, "--max-clients");
    child_arg(st, "%u", s->max_clients);
  }
  child_arg(st, client(s) ? "--places" : "--channels");
  child_arg(st, "%u", s->e->n);
  /* layout: end */
  return true;
}

static void h_started(child_group_t *g, bool ok) {
  tls_sup_t *const s = g->ctx;
  close_fd(&s->ctl_theirs);
  close_fd(&s->link.chan[1]);
  if (!ok) {
    close_fd(&s->ctl_fd);
    link_close(s);
    return;
  }
  s->epoch++;
  s->bad_why = 0;
  atomic_store_explicit(&s->e->shm->pid, (uint32_t)g->p[0].pid, memory_order_relaxed);
  atomic_fetch_add_explicit(&s->e->shm->starts, 1, memory_order_relaxed);
  link_hand(s);
  send_profiles(s, UINT32_MAX, 0, false);
}

static void h_ended(child_group_t *g) {
  tls_sup_t *const s = g->ctx;
  const int st = g->p[0].status;
  close_fd(&s->ctl_fd);
  s->again = false;
  const int rc = WIFEXITED(st) ? WEXITSTATUS(st) : 0;
  if (s->bad_why)
    down_because(s, s->bad_why == TLS_LINK_LOST ? KARIDNS_TLS_DOWN_LOST : s->bad_why == TLS_BAD_STILL || s->bad_why == TLS_BAD_STUCK ? KARIDNS_TLS_DOWN_STILL : KARIDNS_TLS_DOWN_BROKEN,
                 s->bad_why);
  else if (WIFSIGNALED(st)) down_because(s, KARIDNS_TLS_DOWN_SIGNAL, (uint32_t)WTERMSIG(st));
  else down_because(s, rc == 127 ? KARIDNS_TLS_DOWN_CANNOT_START : rc == TLS_EXIT_USAGE || rc == TLS_EXIT_LAYOUT ? KARIDNS_TLS_DOWN_VERSION : KARIDNS_TLS_DOWN_EXIT, (uint32_t)rc);
  atomic_store_explicit(&s->e->shm->pid, 0, memory_order_relaxed);
  s->down_owed = s->epoch;
  say_down(s);
}

static void h_tick(child_group_t *g) {
  tls_sup_t *const s = g->ctx;
  tls_req_msg_t q[256];
  for (int i = 0; i < 64 && s->req_fd >= 0; i++) {       /* (several requests are one reload, that of the last number; a full pipe is read in one turn) */
    const ssize_t n = read(s->req_fd, q, sizeof(q));
    if (n == 0) close_fd(&s->req_fd);      /* (the Backend has closed it: it would be readable for ever) */
    if (n <= 0) break;
    for (size_t k = 0; k < (size_t)n / sizeof(q[0]); k++) {
      /* (a number that is here already: the Backend asks every second until karidns-tls has answered, also while that does not run, and the file is read once) */
      if (q[k].type == TLS_REQ_RELOAD && q[k].a != s->reread.asked) child_reread_ask(&s->reread, q[k].a);
      else if (q[k].type == TLS_REQ_BAD) link_bad(s, q[k].a, q[k].b);
      else if (q[k].type == TLS_REQ_LISTENER) closed_came(s, q[k].a);
      else if (q[k].type == TLS_REQ_OFF) s->closed = 0;
    }
  }
  say_down(s);
  if (g->no_start) down_because(s, KARIDNS_TLS_DOWN_CANNOT_START, 0);
  if (child_reread_due(&s->reread)) reload(s);
  else if (s->again && dns_mono_ms() - s->retry_ms >= CHILD_REREAD_MS) send_profiles(s, s->again_listeners, s->again_refused, true);
  check_down(s);
  closed_again(s);
}

static int h_wait_ms(const child_group_t *g) {
  const tls_sup_t *const s = g->ctx;
  const int t = child_reread_wait_ms(&s->reread);
  return t >= 0 && t < 1000 ? t : 1000;    /* (the backstop for a SIGIO that did not come, and check_down()) */
}

static const child_ops_t k_ops = {
  .init = h_init_or_without, .open = h_open_or_without, .after_fork_manager = h_after_fork_manager, .close_in_child = h_close_in_child, .prepare = h_prepare, .started = h_started, .ended = h_ended,
  .tick = h_tick, .wait_ms = h_wait_ms,
};

void tls_sup_setup(tls_sup_t *s, tls_end_t *e) {
  memset(s, 0, sizeof(*s));
  s->e = e;
  s->shm_fd = s->req_fd = s->ctl_fd = s->ctl_theirs = s->be_fd = -1;
  s->link.mem = s->link.bell_b = s->link.bell_t = s->link.chan[0] = s->link.chan[1] = -1;
  for (uint32_t i = 0; i < TLS_PEER_PLACES; i++) s->link.xbell[i] = -1;
  s->retry_every_ms = TLS_SUP_RETRY_MS;
  s->closed_every_ms = TLS_SUP_CLOSED_MS;
  s->prog = (child_prog_t){
    .name = "karidns-tls",
    .log = { "[TLS]", client(s) ? "karidns-tls (client)" : "karidns-tls", LOGC_NETWORK, LOG_ERR },         /* it parses what anybody sends: no line of it is above LOG_ERR */
    .log_nonblock = true,                  /* (a manager that is stopped does not stop DNS over TLS) */
    .exit_text = exit_text,
    /* it holds the TLS keys: no copy of itself (a SIGKILL is then the end of it), no core file.  Descriptors: init() */
    .lim = { .nproc = CHILD_LIMIT(0), .nofile = CHILD_LIMIT(client(s) ? TLS_FDS_CLIENT : TLS_FDS_BESIDE), .core = CHILD_LIMIT(0), .as = CHILD_LIMIT(TLS_AS_MAX), .no_new_privs = CHILD_NNP_ON,
             /* no limit on the buffers of sockets: the kernel compares it with all sockets of the user who made them, root.  The server's own are counted with 200 MB before the first client
              * comes, so a limit that means anything would keep every client's send buffer from growing */
             .sbsize = { .set = false } },
    .nice = TLS_NICE,
  };
  s->g.name = client(s) ? "karidns-tls (client)" : s->prog.name;
  s->g.codes = (child_codes_t){ .stopped = "tls.proxy.stopped", .unusable = "tls.proxy.unusable" };
  s->g.ops = &k_ops;
  s->g.n = 1;
  s->g.prog[0] = &s->prog;
  s->g.stop_ms = TLS_SUP_STOP_MS;
  s->g.ctx = s;
}

void tls_sup_free(tls_sup_t *s) {
  h_close_in_child(&s->g, CHILD_ROLE_ROUTER);
  free(s->prof);
  s->prof = NULL;
  s->nprof = 0;
  if (s->e->shm) (void)munmap(s->e->shm, sizeof(*s->e->shm));
  s->e->shm = NULL;
  s->e->wanted = false;
  s->g.enabled = false;
}
