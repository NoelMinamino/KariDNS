/* dns_tls_sup.c - see dns_tls_sup.h */
#include "dns_tls_sup.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/capsicum.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include "dns_log.h"
#include "dns_priv_sandbox.h"
#include "dns_utils.h"

#define TLS_SUP_RETRY_MS 60000             /* the files of a listener without a certificate are tried this often */
#define TLS_SUP_STOP_MS 10000              /* (the messages on their way get that long) */
#define TLS_FDS_BESIDE 64                  /* descriptors of karidns-tls besides one for each client */
#define TLS_AS_MAX (512ull << 20)

_Static_assert(KARIDNS_TLS_LISTEN_MAX <= TLS_MSG_LISTENERS_MAX, "a listener is a bit of tls_ctx_msg_t.listeners");
_Static_assert(KARIDNS_TLS_NAME_MAX < sizeof(((tls_ctx_msg_t *)0)->name) && KARIDNS_TLS_CIPHERS_MAX < sizeof(((tls_ctx_msg_t *)0)->ciphers), "the texts fit");
_Static_assert((int)TLS_PROTO_1_2 == (int)TLS_MSG_PROTO_1_2 && (int)TLS_PROTO_1_3 == (int)TLS_MSG_PROTO_1_3, "one set of protocol bits");

static const char *const k_file_name[3] = { "cert-file", "key-file", "ca-file" };

static void close_fd(int *fd) {
  if (*fd >= 0) close(*fd);
  *fd = -1;
}

/* ---- the profiles ---- */

/* The profiles that the bound listeners use in cfg.  A listener that cfg does not have any more is in none: it keeps its certificate until the restart that removes it */
static void profiles_from(tls_sup_t *s, const server_config_t *cfg) {
  s->nprof = 0;
  s->idle_ms = cfg_tls_idle_ms(cfg);
  for (int p = 0; p < cfg->tls_profile_count && p < KARIDNS_TLS_PROFILES_MAX; p++) {
    const tls_profile_t *t = &cfg->tls_profiles[p];
    uint32_t bits = 0;
    for (int l = 0; l < s->nlisten; l++)
      for (int i = 0; i < cfg->tls_listen_count; i++) {
        const tls_listen_t *n = &cfg->tls_listen[i];
        if (n->profile == p && n->a.family == s->addr[l].family && n->a.port == s->addr[l].port && memcmp(n->a.addr, s->addr[l].addr, 16) == 0) bits |= 1u << l;
      }
    if (!bits || !t->cert_file || !t->key_file) continue;
    tls_sup_profile_t *q = &s->prof[s->nprof++];
    memset(q, 0, sizeof(*q));
    q->m.magic = TLS_MSG_MAGIC;
    q->m.type = TLS_MSG_CTX;
    q->m.listeners = bits;
    q->m.seq = s->reread.loaded;            /* (kept with the profile: a later reload that cannot be read is answered, and these files are not those of its number) */
    q->m.protocols = t->protocols;
    q->m.prefer_server_ciphers = t->prefer_server_ciphers;
    q->m.session_tickets = !t->session_tickets_set || t->session_tickets;
    q->m.has_ca = t->ca_file != NULL;
    snprintf(q->m.name, sizeof(q->m.name), "%s", t->name);
    snprintf(q->m.ciphers, sizeof(q->m.ciphers), "%s", t->ciphers ? t->ciphers : "");
    snprintf(q->m.cipher_suites, sizeof(q->m.cipher_suites), "%s", t->cipher_suites ? t->cipher_suites : "");
    snprintf(q->file[0], sizeof(q->file[0]), "%s", t->cert_file);
    snprintf(q->file[1], sizeof(q->file[1]), "%s", t->key_file);
    snprintf(q->file[2], sizeof(q->file[2]), "%s", t->ca_file ? t->ca_file : "");
  }
}

/* The files of a profile, to be read and nothing else.  The number of them, or -1 with err */
static int profile_open(const tls_sup_profile_t *q, int fds[3], char *err, size_t errlen) {
  const int want = q->m.has_ca ? 3 : 2;
  int n = 0;
  for (; n < want; n++) {
    struct stat st;
    cap_rights_t r;
    const char *bad = NULL;
    /* (O_NONBLOCK: a FIFO of that name does not stop the manager) */
    fds[n] = open(q->file[n], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fds[n] < 0 || fstat(fds[n], &st) != 0) bad = strerror(errno);
    else if (!S_ISREG(st.st_mode)) bad = "not a regular file";
    cap_rights_init(&r, CAP_READ);
    if (!bad && !limit_fd_rights(fds[n], &r, "TLS file")) bad = "its descriptor cannot be limited to reading";
    if (!bad) continue;
    snprintf(err, errlen, "tls '%s': %s '%s': %s", q->m.name, k_file_name[n], q->file[n], bad);
    close_fd(&fds[n]);
    while (n > 0) close(fds[--n]);
    return -1;
  }
  return n;
}

/* What karidns-tls has to load for these listeners, and the end of the set.  refused: tls statements that failed before this */
static void send_profiles(tls_sup_t *s, uint32_t listeners, uint32_t refused) {
  char err[KARIDNS_DB_PATH_MAX + 300];
  if (s->ctl_fd < 0) return;
  s->retry_ms = dns_mono_ms();
  for (int i = 0; i < s->nprof; i++) {
    int fds[3];
    if (!(s->prof[i].m.listeners & listeners)) continue;
    const int n = profile_open(&s->prof[i], fds, err, sizeof(err));
    if (n < 0) {
      atomic_fetch_add_explicit(&g_tls_shm->reload_errors, 1, memory_order_relaxed);
      syslog(LOG_ERR, "[TLS] (tls.cert.refused) %s; the certificate in use, if there is one, stays", err);
      refused++;
      continue;
    }
    if (!child_send_fds(s->ctl_fd, &s->prof[i].m, sizeof(s->prof[i].m), fds, n)) {
      syslog(LOG_ERR, "[TLS] (tls.cert.refused) tls '%s': cannot hand the files to karidns-tls: %m", s->prof[i].m.name);
      refused++;
    }
    for (int k = 0; k < n; k++) close(fds[k]);
  }
  tls_ctx_msg_t end;
  memset(&end, 0, sizeof(end));
  end.magic = TLS_MSG_MAGIC;
  end.type = TLS_MSG_COMMIT;
  end.seq = s->reread.loaded;
  end.refused = refused;
  end.idle_ms = s->idle_ms;
  if (!child_send_fds(s->ctl_fd, &end, sizeof(end), NULL, 0)) syslog(LOG_ERR, "[TLS] (tls.cert.refused) cannot tell karidns-tls to use the certificates: %m");
}

/* The Backend has taken a new configuration: read the same file, and hand over the certificates it names */
static void reload(tls_sup_t *s) {
  server_config_t *c = child_config_read(s->config_path, "[TLS]");
  if (!c) {
    send_profiles(s, 0, 1);
    return;
  }
  profiles_from(s, c);
  send_profiles(s, UINT32_MAX, 0);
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
  s->down_ms = now;
  for (int i = 0; i < s->nprof; i++) mine |= s->prof[i].m.listeners;      /* (one that the configuration does not have any more gets no certificate: a reload has said so) */
  const uint32_t down = atomic_load_explicit(&g_tls_shm->listeners_down, memory_order_relaxed) & mine;
  for (int l = 0; l < s->nlisten; l++) {
    const uint32_t b = 1u << l;
    if ((down & b) && !(s->down & b))
      syslog(LOG_CRIT, "[TLS] (tls.cert.none) the listener %s#%d has no usable certificate: it closes every connection.  The files are tried again every %d s (or repair them and reload)", s->addr[l].text,
             (int)s->addr[l].port, s->retry_every_ms / 1000);
    else if (!(down & b) && (s->down & b))
      syslog(LOG_NOTICE, "[TLS] the listener %s#%d has a certificate again", s->addr[l].text, (int)s->addr[l].port);
  }
  s->down = down;
  if (down && now - s->retry_ms >= s->retry_every_ms) send_profiles(s, down, 0);
}

/* ---- the start of the server ---- */

/* A listener as the workers' TCP listeners are (dns_server_core.c worker_thread_func()), but one for the whole Backend.  -1: errno */
static int listener_open(const listen_addr_t *la) {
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
  if (bind(fd, (struct sockaddr *)&ss, sl) == 0 && listen(fd, 1024) == 0) return fd;
  const int e = errno;
  close(fd);
  errno = e;
  return -1;
}

static void listeners_close(void) {
  for (int i = 0; i < KARIDNS_TLS_LISTEN_MAX; i++) close_fd(&g_tls_listen_fd[i]);
}

static bool listeners_open(const tls_sup_t *s, char *err, size_t errlen) {
  for (int i = 0; i < s->nlisten; i++) {
    g_tls_listen_fd[i] = listener_open(&s->addr[i]);
    if (g_tls_listen_fd[i] >= 0) continue;
    snprintf(err, errlen, "cannot listen on TCP port %d on %s for DNS over TLS: %s", (int)s->addr[i].port, s->addr[i].text, strerror(errno));
    listeners_close();
    return false;
  }
  return true;
}

static bool h_init(child_group_t *g, const child_env_t *env, char *err, size_t errlen) {
  tls_sup_t *const s = g->ctx;
  const server_config_t *const cfg = env->cfg;
  if (cfg->tls_listen_count == 0) return true;
  s->nlisten = cfg->tls_listen_count;
  for (int i = 0; i < s->nlisten; i++) s->addr[i] = cfg->tls_listen[i].a;
  s->max_clients = cfg_tls_clients(cfg);
  s->prog.lim.nofile.v = s->max_clients + TLS_FDS_BESIDE;
  g->id[0] = env->run_id;
  if (snprintf(g->path[0], sizeof(g->path[0]), "%s", cfg_tls_proxy_path(cfg)) >= (int)sizeof(g->path[0]) ||
      snprintf(s->config_path, sizeof(s->config_path), "%s", env->config_path ? env->config_path : "") >= (int)sizeof(s->config_path)) {
    snprintf(err, errlen, "tls-proxy-path or the path of the configuration file is too long");
    return false;
  }
  if (!child_group_check(g, err, errlen)) return false;
  s->prof = calloc(KARIDNS_TLS_PROFILES_MAX, sizeof(*s->prof));
  if (!s->prof) {
    snprintf(err, errlen, "out of memory");
    return false;
  }
  profiles_from(s, cfg);
  bool ok = true;
  for (int i = 0; ok && i < s->nprof; i++) {
    int fds[3];
    int n = profile_open(&s->prof[i], fds, err, errlen);
    ok = n > 0;
    while (n > 0) close(fds[--n]);
  }
  if (ok) ok = listeners_open(s, err, errlen);          /* (tried now, where the terminal still sees the reason; opened for good by h_open(), after the broker is forked) */
  listeners_close();
  if (!ok) {
    tls_sup_free(s);
    return false;
  }
  g->enabled = true;
  return true;
}

static bool h_open(child_group_t *g, char *err, size_t errlen) {
  tls_sup_t *const s = g->ctx;
  if (!listeners_open(s, err, errlen)) return false;
  s->shm_fd = shm_open(SHM_ANON, O_RDWR | O_CLOEXEC, 0600);
  void *m = MAP_FAILED;
  if (s->shm_fd >= 0 && ftruncate(s->shm_fd, (off_t)sizeof(tls_shm_t)) == 0) m = mmap(NULL, sizeof(tls_shm_t), PROT_READ | PROT_WRITE, MAP_SHARED, s->shm_fd, 0);
  if (m == MAP_FAILED) {
    snprintf(err, errlen, "cannot make the counters of karidns-tls: %s", strerror(errno));
    return false;
  }
  g_tls_shm = m;                           /* (zero filled) */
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
  g_tls_req_fd = q[1];
  return true;
}

static void h_after_fork_manager(child_group_t *g) {
  const tls_sup_t *const s = g->ctx;
  listeners_close();
  close_fd(&g_tls_req_fd);
  if (!child_fd_sigio(s->req_fd)) syslog(LOG_WARNING, "[TLS] Cannot arm SIGIO: %m; a reload of the certificates waits for the next poll");
}

static void h_close_in_child(child_group_t *g, child_role_t role) {
  tls_sup_t *const s = g->ctx;
  close_fd(&s->shm_fd);
  close_fd(&s->req_fd);
  close_fd(&s->ctl_fd);
  close_fd(&s->ctl_theirs);
  if (role == CHILD_ROLE_BACKEND) {
    cap_rights_t w;
    cap_rights_init(&w, CAP_WRITE);
    if (g_tls_req_fd >= 0 && !limit_fd_rights(g_tls_req_fd, &w, "TLS reload requests")) close_fd(&g_tls_req_fd);      /* (said there; without it a reload does not reach the certificates) */
    return;
  }
  listeners_close();
  close_fd(&g_tls_req_fd);
}

/* ---- karidns-tls ---- */

/* The descriptors karidns-tls expects: 3 the certificates, 4 the counters */
static bool h_prepare(child_group_t *g, child_start_t *st, char *err, size_t errlen) {
  tls_sup_t *const s = g->ctx;
  int ctl[2];
  static cap_rights_t in, map, out;
  if (!child_dgram_pair(ctl, (int)(sizeof(tls_ctx_msg_t) + 512) * (KARIDNS_TLS_PROFILES_MAX + 1) * 2)) {
    snprintf(err, errlen, "no descriptors: %s", strerror(errno));
    return false;
  }
  s->ctl_fd = ctl[0];
  s->ctl_theirs = ctl[1];
  cap_rights_init(&in, CAP_READ, CAP_EVENT);
  cap_rights_init(&map, CAP_MMAP_RW);
  cap_rights_init(&out, CAP_WRITE);
  /* layout: begin */
  child_fd(st, s->ctl_theirs, &in);
  child_fd(st, s->shm_fd, &map);
  st->log_rights = &out;
  child_arg(st, "--role");
  child_arg(st, "server");
  child_arg(st, "--max-clients");
  child_arg(st, "%u", s->max_clients);
  /* layout: end */
  return true;
}

static void h_started(child_group_t *g, bool ok) {
  tls_sup_t *const s = g->ctx;
  close_fd(&s->ctl_theirs);
  if (!ok) {
    close_fd(&s->ctl_fd);
    return;
  }
  atomic_store_explicit(&g_tls_shm->pid, (uint32_t)g->p[0].pid, memory_order_relaxed);
  atomic_fetch_add_explicit(&g_tls_shm->starts, 1, memory_order_relaxed);
  send_profiles(s, UINT32_MAX, 0);
}

static void h_ended(child_group_t *g) {
  tls_sup_t *const s = g->ctx;
  close_fd(&s->ctl_fd);
  atomic_store_explicit(&g_tls_shm->pid, 0, memory_order_relaxed);
  atomic_store_explicit(&g_tls_shm->active, 0, memory_order_relaxed);
}

static void h_tick(child_group_t *g) {
  tls_sup_t *const s = g->ctx;
  uint32_t seq[256];
  for (int i = 0; i < 64 && s->req_fd >= 0; i++) {       /* (several requests are one reload, that of the last number; a full pipe is read in one turn) */
    const ssize_t n = read(s->req_fd, seq, sizeof(seq));
    if (n == 0) close_fd(&s->req_fd);      /* (the Backend has closed it: it would be readable for ever) */
    if (n <= 0) break;
    if (n >= (ssize_t)sizeof(seq[0])) child_reread_ask(&s->reread, seq[(size_t)n / sizeof(seq[0]) - 1]);
  }
  if (child_reread_due(&s->reread)) reload(s);
  check_down(s);
}

static int h_wait_ms(const child_group_t *g) {
  const tls_sup_t *const s = g->ctx;
  const int t = child_reread_wait_ms(&s->reread);
  return t >= 0 && t < 1000 ? t : 1000;    /* (the backstop for a SIGIO that did not come, and check_down()) */
}

static const child_ops_t k_ops = {
  .init = h_init, .open = h_open, .after_fork_manager = h_after_fork_manager, .close_in_child = h_close_in_child, .prepare = h_prepare, .started = h_started, .ended = h_ended,
  .tick = h_tick, .wait_ms = h_wait_ms,
};

void tls_sup_setup(tls_sup_t *s) {
  memset(s, 0, sizeof(*s));
  s->shm_fd = s->req_fd = s->ctl_fd = s->ctl_theirs = -1;
  s->retry_every_ms = TLS_SUP_RETRY_MS;
  s->prog = (child_prog_t){
    .name = "karidns-tls",
    .log = { "[TLS]", "karidns-tls", LOGC_NETWORK, LOG_ERR },         /* it parses what anybody sends: no line of it is above LOG_ERR */
    .log_nonblock = true,                  /* (a manager that is stopped does not stop DNS over TLS) */
    /* it holds the TLS keys: no copy of itself (a SIGKILL is then the end of it), no core file.  Descriptors: init() */
    .lim = { .nproc = CHILD_LIMIT(0), .nofile = CHILD_LIMIT(TLS_FDS_BESIDE), .core = CHILD_LIMIT(0), .as = CHILD_LIMIT(TLS_AS_MAX), .no_new_privs = CHILD_NNP_ON, .sbsize = { .set = false } },       /* (the buffers of sockets: to be measured) */
  };
  s->g.name = s->prog.name;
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
  if (g_tls_shm) (void)munmap(g_tls_shm, sizeof(*g_tls_shm));
  g_tls_shm = NULL;
  s->g.enabled = false;
}
