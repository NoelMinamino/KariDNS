/* dns_peer.c - the connections to primaries and to the targets of a NOTIFY over TCP (dns_peer.h) */
#include "dns_peer.h"
#include "dns_priv_sandbox.h"

#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define PEER_EXCHANGE_MAX 1024      /* the longest message of peer_exchange(): a signed NOTIFY */

struct peer_conn_s {
  int fd;
};

const char *peer_why_text(peer_why_t why) {
  switch (why) {
    case PEER_OPENED: return "connected";
    case PEER_UNREACHABLE: return "cannot connect";
    case PEER_NO_RIGHTS: return "cannot limit the rights of the socket";
    case PEER_NO_MEMORY: return "out of memory";
    case PEER_NO_WAY: return "it is not known whether it is to be reached with TLS: a defect of this server, nothing was sent";
    case PEER_NO_TLS: return "this version cannot use TLS for it";
  }
  return "?";
}

/* A socket, with nothing written on it yet: the one place where one is opened for clear text */
static peer_why_t open_plain(peer_conn_t *c, const struct sockaddr_storage *to, const tcp_sockopts_t *o) {
  struct sockaddr_storage a = *to;
  c->fd = broker_connect_opts(a.ss_family, SOCK_STREAM, (struct sockaddr *)&a, a.ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6), o);
  if (c->fd < 0) return PEER_UNREACHABLE;
  if (limit_client_socket_rights(c->fd)) return PEER_OPENED;      /* (else logged: a socket with wide rights is not used) */
  close(c->fd);
  return PEER_NO_RIGHTS;
}

peer_conn_t *peer_open(const peer_via_t *via, const struct sockaddr_storage *to, const tcp_sockopts_t *o, peer_why_t *why) {
  peer_conn_t *const c = calloc(1, sizeof(*c));
  *why = !c ? PEER_NO_MEMORY : via->way == PEER_PLAIN ? open_plain(c, to, o) : via->way == PEER_TLS ? PEER_NO_TLS : PEER_NO_WAY;
  if (*why == PEER_OPENED) return c;
  free(c);
  return NULL;
}

void peer_close(peer_conn_t *c) {
  close(c->fd);
  free(c);
}

void peer_timeout(peer_conn_t *c, uint32_t secs, bool both) {
  const struct timeval tv = { .tv_sec = (time_t)secs };
  setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  if (both) setsockopt(c->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

bool peer_send(peer_conn_t *c, const uint8_t *msg, size_t len) { return send(c->fd, msg, len, 0) == (ssize_t)len; }

int peer_read(peer_conn_t *c, tcp_stream_ctx_t *ctx, uint8_t **msg, uint16_t *len) { return read_dns_tcp_message(c->fd, ctx, msg, len); }

/* Wait until fd is ready for ev or deadline_ms (CLOCK_MONOTONIC) has passed */
static int notify_tcp_wait(int fd, short ev, int64_t deadline_ms) {
  for (;;) {
    int64_t left = deadline_ms - dns_mono_ms();
    if (left <= 0) return NOTIFY_TCP_TIMEOUT;
    struct pollfd pfd = {.fd = fd, .events = ev};
    int r = poll(&pfd, 1, left > 60000 ? 60000 : (int)left);
    if (r > 0) return NOTIFY_TCP_OK; /* ready, or HUP / ERR: the next send() / recv() says which */
    if (r < 0 && errno != EINTR) return NOTIFY_TCP_IO;
  }
}

/* send (wr) or receive exactly n octets; the whole transfer is held to deadline_ms (a peer that sends one octet a second does not hold the thread) */
static int notify_tcp_io(int fd, uint8_t *buf, size_t n, bool wr, int64_t deadline_ms) {
  size_t done = 0;
  while (done < n) {
    int w = notify_tcp_wait(fd, wr ? POLLOUT : POLLIN, deadline_ms);
    if (w != NOTIFY_TCP_OK) return w;
    ssize_t k = wr ? send(fd, buf + done, n - done, MSG_NOSIGNAL | MSG_DONTWAIT) : recv(fd, buf + done, n - done, MSG_DONTWAIT);
    if (k < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
      return NOTIFY_TCP_IO;
    }
    if (k == 0) return wr ? NOTIFY_TCP_IO : NOTIFY_TCP_CLOSED;
    done += (size_t)k;
  }
  return NOTIFY_TCP_OK;
}

/* Send one DNS message over the connected TCP socket fd (RFC 1035 §4.2.2: a two-octet length first) and read the one message that answers it.
 * The answer is the peer's: its length is checked against the header size and cap before anything is read into resp.  timeout_ms covers the
 * whole exchange. */
int notify_tcp_roundtrip(int fd, const uint8_t *msg, size_t len, uint8_t *resp, size_t cap, size_t *resp_len, int timeout_ms) {
  uint8_t frame[2 + PEER_EXCHANGE_MAX];
  if (len > PEER_EXCHANGE_MAX) return NOTIFY_TCP_IO;
  frame[0] = (uint8_t)(len >> 8);
  frame[1] = (uint8_t)(len & 0xFF);
  memcpy(frame + 2, msg, len);
  int64_t deadline = dns_mono_ms() + (timeout_ms > 0 ? timeout_ms : 1);
  int rc = notify_tcp_io(fd, frame, 2 + len, true, deadline);
  if (rc != NOTIFY_TCP_OK) return rc;
  uint8_t lp[2];
  if ((rc = notify_tcp_io(fd, lp, 2, false, deadline)) != NOTIFY_TCP_OK) return rc;
  size_t rl = ((size_t)lp[0] << 8) | lp[1];
  if (rl < DNS_HEADER_SIZE || rl > cap) return NOTIFY_TCP_BAD_LENGTH;
  if ((rc = notify_tcp_io(fd, resp, rl, false, deadline)) != NOTIFY_TCP_OK) return rc;
  *resp_len = rl;
  return NOTIFY_TCP_OK;
}

int peer_exchange(peer_conn_t *c, const uint8_t *msg, size_t len, uint8_t *resp, size_t cap, size_t *resp_len, int timeout_ms) {
  return notify_tcp_roundtrip(c->fd, msg, len, resp, cap, resp_len, timeout_ms);
}

#ifdef KARIDNS_UNIT_TEST
peer_conn_t *peer_test_fd(int fd) {
  static _Thread_local peer_conn_t c;
  c.fd = fd;
  return &c;
}
#endif
