#ifndef DNS_TLS_LINK_H
#define DNS_TLS_LINK_H

/*
 * dns_tls_link.h - the Backend's side of karidns-tls (0.8 A3).  So far: the reload of the certificates, which the Backend asks the manager for, and the counters.  The
 * descriptors are made by the manager before the fork (dns_tls_sup.c).
 */

#include <stddef.h>
#include "dns_config_parser.h"
#include "tls_msg.h"

/* Until this build has a listener for it: why a configuration with `listen-on ... tls` is refused, at the start and by a reload */
#define TLS_NOT_IN_THIS_BUILD "listen-on ... tls (DNS over TLS) is not in this build yet"

extern int g_tls_listen_fd[KARIDNS_TLS_LISTEN_MAX];   /* the DNS-over-TLS listeners, in the order of server_config_t.tls_listen at the start; -1: none */
extern int g_tls_req_fd;                   /* to the manager: the write end of a non-blocking pipe (a socket could carry a descriptor there); -1: no TLS listener */
extern tls_shm_t *g_tls_shm;               /* NULL: no TLS listener */

/* The manager is asked to load the certificates again (from one thread) */
void tls_reload_request(void);
/* What came of the last request, waited for at most ms: how many tls statements were refused (0: none, or no TLS listener), -1: no word yet, -2: karidns-tls does not run */
int tls_reload_wait(int ms);
/* "tls.<name>=<n>" lines for karictl; without a TLS listener only tls.enabled=0 */
size_t tls_format_stats(char *buf, size_t cap);

#endif /* DNS_TLS_LINK_H */
