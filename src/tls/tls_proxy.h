#ifndef TLS_PROXY_H
#define TLS_PROXY_H

/*
 * tls_proxy.h - the work of karidns-tls in the server role (RFC 7858): it gets the clients' sockets from the Backend, does the handshakes, and carries DNS messages between the clients and
 * the link (tls_conn.h).  It never looks into a message.
 *
 * One thread, one kqueue, nothing opened: every descriptor comes from the start, or with a message of the Backend or the manager.
 */

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>
#include "tls_msg.h"
#include "tls_ring.h"

typedef struct {
  int cert_fd;                             /* the manager's messages (tls_ctx_msg_t) */
  int chan_fd;                             /* the Backend's (tls_open_msg_t, with a client's socket) */
  int bell_fd;                             /* wakes us */
  int peer_bell_fd;                        /* wakes the Backend */
  uint32_t channels;                       /* for zone transfers: at most TLS_XFER_CHANNELS */
  int xbell_fd[TLS_XFER_CHANNELS];         /* the first `channels`: each wakes the Backend's thread of one */
  tls_link_mem_t *mem;
  tls_shm_t *shm;
  int nlisten;
  unsigned max_clients;
  int ticket_key_ms;                       /* the keys of the session tickets are replaced this often */
  pid_t manager;                           /* our parent: end when it does (0: a test, no parent and no signals) */
} tls_proxy_cfg_t;

typedef struct tls_proxy tls_proxy_t;

/* Everything that needs memory or a new kernel object is made here, before the sandbox.  NULL: errno */
tls_proxy_t *tls_proxy_new(const tls_proxy_cfg_t *cfg);
/* Until SIGTERM / SIGINT, the end of the manager or tls_proxy_stop(): 0.  1: the kqueue failed.  TLS_EXIT_LINK: the Backend broke the rules of the link */
int tls_proxy_run(tls_proxy_t *p);
void tls_proxy_stop(tls_proxy_t *p);       /* from another thread (tests) */
void tls_proxy_free(tls_proxy_t *p);
/* --role check: the messages with the certificates that lie in cert_fd, up to the end of the set.  0: a server could use all of them; TLS_EXIT_CERT: one cannot be used, and a line says why */
int tls_proxy_check(int cert_fd);
/* A line for the manager: "<prio>[TLS] ..." on stderr, never waiting for it (a full pipe drops the line) */
void tls_log(int prio, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

/* For the client role too (tls_client.c) */
typedef struct { char *txt[3]; size_t len[3]; } tls_files_t;      /* cert-file, key-file, ca-file; NULL: it does not come */
/* The files of a message, whole (1 MB at most).  false: err; they are not those that m->files says, or one cannot be read.  In both cases tls_files_free() */
bool tls_files_read(tls_files_t *t, const tls_ctx_msg_t *m, const int *fds, int nfd, char err[400]);
void tls_files_free(tls_files_t *t);
/* After tls_recv_fds() returned -1: there was a message, and the kernel threw it away, because there is no room for a descriptor of it */
bool tls_thrown_away(void);
int64_t tls_now_ms(void);
void tls_ctx_msg_texts(tls_ctx_msg_t *m);  /* the texts of a message end somewhere */

#endif /* TLS_PROXY_H */
