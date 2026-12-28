/*
 * karidns-tls - the TLS end of KariDNS (0.8 A3).  Started by the manager when the configuration has a `listen-on ... tls` statement, or a `tls` at a primary or a NOTIFY target, never by hand.
 *
 *   karidns-tls --link N --role server --listeners N --max-clients N --channels N --manager-pid N
 *   karidns-tls --link N --role client --places N --manager-pid N
 *   karidns-tls --link N --role check --manager-pid N
 *
 * The first serves the clients of the listeners (tls_proxy.c), the second connects this server to primaries and NOTIFY targets (tls_client.c); a server can have both, and they know nothing of each other.
 *
 * The third one runs for a moment at the start of the server, with the same user, limits and sandbox: it says whether the certificates, keys and ciphers of the tls statements can be used, so that
 * neither the manager nor any other process of karidns reads a private key.  It has the descriptors 0 to 3 only.
 *
 * A program of its own so that the processes with zones and TSIG keys never hold a TLS key or parse TLS, and so that this one, started with exec, holds neither zones
 * nor TSIG keys.  Descriptors: 0 and 1 /dev/null, 2 the messages for the manager, 3 the manager's certificates (tls_msg.h), 4 the counters, 5 the memory of the link to the Backend
 * (tls_ring.h), 6 the channel on which the Backend sends the clients' sockets, 7 the bell that wakes this process, 8 the one that wakes the Backend, from 9 on (--channels) those that wake the Backend's
 * threads for the zone transfers (--role client: --places, for the threads that wait for a peer; 6 brings the sockets to the peers); each with no more rights than that
 * (dns_child_sup.c limits them before the exec).  No listener: the Backend accepts.  It enters capability mode (with PROC_TRAPCAP: a violation is SIGTRAP) before it reads the first octet of
 * a client or a key.
 */
#include <errno.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/capsicum.h>
#include <sys/mman.h>
#include <sys/procctl.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include "tls_client.h"
#include "tls_proxy.h"

#ifdef KARIDNS_UNIT_TEST
#define STATIC_TLS
#else
#define STATIC_TLS static
#endif

enum { FD_CERT = 3, FD_SHM, FD_MEM, FD_CHAN, FD_BELL, FD_PEER_BELL, FD_XBELL };      /* (FD_XBELL: the first of --channels) */
#define TICKET_KEY_MS (24 * 3600 * 1000)   /* RFC 9325 3.4: changed regularly, "e.g., once every week", and twice the life of a ticket (2 h) at least */

/* What libc and OpenSSL look up in files at the first use.  In capability mode the first certificate check (the time zone of gmtime_r(); tzset() alone does not read it) or
 * the first strerror() (the message catalog) would end the process. */
STATIC_TLS bool tls_warm_up(void) {
  unsigned char r[32];
  const time_t now = time(NULL);
  struct tm tm;
  tzset();
  if (OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL) != 1) return false;
  if (RAND_bytes(r, sizeof(r)) != 1 || RAND_priv_bytes(r, sizeof(r)) != 1) return false;
  if (!gmtime_r(&now, &tm) || !localtime_r(&now, &tm)) return false;
  if (!strerror(ENOENT)[0]) return false;
  /* the provider's tables: a context and a key made once */
  SSL_CTX *c = SSL_CTX_new(TLS_server_method());
  EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
  const bool ok = c && k;
  EVP_PKEY_free(k);
  SSL_CTX_free(c);
  ERR_clear_error();
  return ok;
}

/* min..max; -1: not a number of that range */
STATIC_TLS int tls_arg_num(const char *s, int min, int max) {
  char *end = NULL;
  errno = 0;
  const long v = strtol(s, &end, 10);
  return errno == 0 && end != s && *end == '\0' && v >= min && v <= max ? (int)v : -1;
}

/* 0, or the exit status.  The number of the layout comes first: what the other arguments and the descriptors mean depends on it.  *places: --role client, at least 1; else 0 */
STATIC_TLS int tls_parse_args(int argc, char **argv, tls_proxy_cfg_t *c, uint32_t *places) {
  bool role = false, check = false, client = false;
  int clients = 0, manager = 0, channels = -1, np = 0;
  *places = 0;
  if (argc < 3 || strcmp(argv[1], "--link") != 0 || tls_arg_num(argv[2], 0, INT_MAX) < 0) return TLS_EXIT_USAGE;
  if (tls_arg_num(argv[2], 0, INT_MAX) != (int)TLS_LAYOUT) return TLS_EXIT_LAYOUT;
  for (int i = 3; i + 1 < argc; i += 2) {
    const char *k = argv[i], *v = argv[i + 1];
    if (strcmp(k, "--role") == 0) role = strcmp(v, "server") == 0, check = strcmp(v, "check") == 0, client = strcmp(v, "client") == 0;
    else if (strcmp(k, "--listeners") == 0) c->nlisten = tls_arg_num(v, 1, TLS_MSG_LISTENERS_MAX);
    else if (strcmp(k, "--max-clients") == 0) clients = tls_arg_num(v, 1, 100000);
    else if (strcmp(k, "--channels") == 0) channels = tls_arg_num(v, 0, TLS_XFER_CHANNELS);
    else if (strcmp(k, "--places") == 0) np = tls_arg_num(v, 1, TLS_PEER_PLACES);
    else if (strcmp(k, "--manager-pid") == 0) manager = tls_arg_num(v, 1, INT_MAX);
    else return TLS_EXIT_USAGE;
  }
  if (argc % 2 == 0 || manager < 1) return TLS_EXIT_USAGE;
  if (role ? c->nlisten < 1 || clients < 1 || channels < 0 : c->nlisten != 0 || clients != 0 || channels != -1) return TLS_EXIT_USAGE;
  if ((!role && !check && !client) || (client ? np < 1 : np != 0)) return TLS_EXIT_USAGE;
  *places = (uint32_t)np;
  c->manager = manager;
  c->channels = role ? (uint32_t)channels : 0;
  c->max_clients = (unsigned)clients;      /* 0: --role check */
  return 0;
}

#ifndef KARIDNS_UNIT_TEST
#ifdef __clang__
__attribute__((weak)) int __llvm_profile_write_file(void);
#endif

/* The one way out.  Not exit(): what runs then (the writer of a coverage build, OpenSSL) opens files, and in capability mode that is a SIGTRAP.  A coverage build writes its file here when it still
 * may, as backend_exit() (dns_priv_sandbox.c) */
__attribute__((noreturn)) static void leave(int code) {
#ifdef __clang__
  unsigned int capmode = 0;
  if (__llvm_profile_write_file && !(cap_getmode(&capmode) == 0 && capmode != 0)) (void)__llvm_profile_write_file();
#endif
  _exit(code);
}

static int die(const char *what) {
  tls_log(LOG_ERR, "%s: %s", what, strerror(errno));
  return 1;
}

/* From here on no debugger, no core file (the keys are in this memory) and no file.  0, or the exit status */
static int sandbox(void) {
#ifndef SANITIZER_BUILD
  int arg = PROC_TRACE_CTL_DISABLE;
  if (procctl(P_PID, 0, PROC_TRACE_CTL, &arg) != 0) return die("cannot switch tracing off");
  arg = PROC_TRAPCAP_CTL_ENABLE;
  if (procctl(P_PID, 0, PROC_TRAPCAP_CTL, &arg) != 0) tls_log(LOG_WARNING, "procctl(PROC_TRAPCAP_CTL) failed: %s; a Capsicum violation will be an error, not a SIGTRAP", strerror(errno));
  if (cap_enter() != 0) {
    if (errno != ENOSYS) return die("cannot enter capability mode");
    tls_log(LOG_ERR, "Capsicum is not available in this kernel: running WITHOUT the capability-mode sandbox");      /* (as the Backend, dns_priv_sandbox.c) */
  }
#endif
  return 0;
}

/* The two pages that a role shares with the server */
static bool map(size_t size, tls_shm_t **shm, void **mem) {
  *shm = mmap(NULL, sizeof(tls_shm_t), PROT_READ | PROT_WRITE, MAP_SHARED, FD_SHM, 0);
  *mem = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, FD_MEM, 0);
  if (*shm == MAP_FAILED || *mem == MAP_FAILED) return false;
  close(FD_SHM);
  close(FD_MEM);
  return true;
}

static int run_client(uint32_t places, pid_t manager) {
  tls_client_cfg_t c = { .cert_fd = FD_CERT, .chan_fd = FD_CHAN, .bell_fd = FD_BELL, .places = places, .manager = manager };
  void *mem;
  for (uint32_t i = 0; i < places; i++) c.xbell_fd[i] = FD_XBELL + (int)i;
  if (!map(sizeof(tls_peer_mem_t), &c.shm, &mem)) return die("cannot map the memory it shares with the server");
  c.mem = mem;
  tls_client_t *const p = tls_client_new(&c);
  if (!p) return die("cannot start");
  const int no = sandbox();
  if (no) return no;
  const int rc = tls_client_run(p);
  tls_client_free(p);
  return rc;
}

static int run(int argc, char **argv) {
  tls_proxy_cfg_t c = { .cert_fd = FD_CERT, .chan_fd = FD_CHAN, .bell_fd = FD_BELL, .peer_bell_fd = FD_PEER_BELL, .ticket_key_ms = TICKET_KEY_MS };
  uint32_t places;
  const int bad = tls_parse_args(argc, argv, &c, &places);
  for (uint32_t i = 0; i < c.channels; i++) c.xbell_fd[i] = FD_XBELL + (int)i;
  if (bad == TLS_EXIT_USAGE) fprintf(stderr, "karidns-tls is started by karidns (options { listen-on ... tls <name> { ... }; }), not by hand\n");
  if (bad) return bad;
  /* SIGTERM and SIGINT end the process as they are until the kqueue takes them (tls_proxy_new()): ignored before that, one that comes in between would be lost */
  const int ign[] = { SIGPIPE, SIGHUP, SIGUSR1, SIGUSR2 };
  for (size_t i = 0; i < sizeof(ign) / sizeof(ign[0]); i++) signal(ign[i], SIG_IGN);
  if (!tls_warm_up()) {
    const char *const why = ERR_reason_error_string(ERR_peek_last_error());
    tls_log(LOG_ERR, "OpenSSL cannot be initialized: %s", why ? why : "no detail");
    return 1;
  }
  if (places > 0) return run_client(places, c.manager);
  if (c.max_clients == 0) {
    const int no = sandbox();
    return no ? no : tls_proxy_check(FD_CERT);
  }
  void *mem;
  if (!map(sizeof(tls_link_mem_t), &c.shm, &mem)) return die("cannot map the memory it shares with the server");
  c.mem = mem;
  tls_proxy_t *p = tls_proxy_new(&c);
  if (!p) return die("cannot start");
  const int no = sandbox();
  if (no) return no;
  const int rc = tls_proxy_run(p);
  tls_proxy_free(p);
  return rc;
}

int main(int argc, char **argv) { leave(run(argc, argv)); }
#endif
