/*
 * SPDX-FileCopyrightText: © 2026 Peter Lemenkov and the SeerODBC contributors
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "transport.h"

#include "log.h"
#include "wire.h" /* the replay corpus's recorder (#396) */

#include <stdbool.h>
#include "netcompat.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/ssl.h>
#include <openssl/err.h>
#ifndef _WIN32
#include <arpa/inet.h> /* inet_pton (ws2tcpip.h on Windows) */
#endif

/* OpenSSL writes to the socket itself, so MSG_NOSIGNAL can't reach those
 * writes; a peer reset would raise SIGPIPE and kill the host application.
 * Where SO_NOSIGPIPE exists (macOS/BSD) the socket option covers it. Elsewhere
 * block SIGPIPE on this thread around OpenSSL's writes and swallow one raised
 * meanwhile (the approach libcurl takes), so the write just fails with EPIPE. */
#if !defined(_WIN32) && !defined(SO_NOSIGPIPE)
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <time.h>

typedef struct {
  sigset_t old;
  bool had_pending;
} SigpipeGuard;

static void sigpipe_block(SigpipeGuard *g)
{
  sigset_t set, pend;
  sigemptyset(&set);
  sigaddset(&set, SIGPIPE);
  sigemptyset(&pend);
  sigpending(&pend);
  g->had_pending = sigismember(&pend, SIGPIPE) == 1;
  pthread_sigmask(SIG_BLOCK, &set, &g->old);
}

static void sigpipe_restore(SigpipeGuard *g)
{
  if (!g->had_pending) {
    sigset_t set, pend;
    sigemptyset(&set);
    sigaddset(&set, SIGPIPE);
    sigemptyset(&pend);
    sigpending(&pend);
    if (sigismember(&pend, SIGPIPE) == 1) {
      const struct timespec zero = {0, 0};
      while (sigtimedwait(&set, NULL, &zero) < 0 && errno == EINTR)
        ;
    }
  }
  pthread_sigmask(SIG_SETMASK, &g->old, NULL);
}
#else
typedef int SigpipeGuard;
static void sigpipe_block(SigpipeGuard *g)
{
  (void)g;
}
static void sigpipe_restore(SigpipeGuard *g)
{
  (void)g;
}
#endif

struct SeerTransport {
  seer_socket_t fd;
  SSL *ssl; /* non-NULL once TLS is established */
  SSL_CTX *ctx;
  bool large_frames; /* 4-byte packet length (§ ver >= 315, #155) */
  bool timed_out;    /* a read or write ran out of time (#403) */
  unsigned wire_id;  /* the connection's id in a wire record, 0 when none (#396) */
};

bool seer_transport_timed_out(const SeerTransport *t)
{
  return t != NULL && t->timed_out;
}

/* A failed recv/send: a socket timeout that ran out is noted as one, and
 * logged as what it is rather than as an errno (#403). */
static void io_failed(SeerTransport *t, const char *what, int e)
{
  if (seer_sock_timed_out(e)) {
    t->timed_out = true;
    seer_log(SEER_LOG_ERROR, "transport: %s timed out", what);
  } else {
    seer_log(SEER_LOG_ERROR, "transport: %s failed (error %d)", what, e);
  }
}

void seer_transport_set_large_frames(SeerTransport *t, int on)
{
  if (t != NULL)
    t->large_frames = (on != 0);
}

int seer_transport_large_frames(const SeerTransport *t)
{
  return t != NULL && t->large_frames;
}

void seer_transport_set_io_timeout(SeerTransport *t, int timeout_ms)
{
  if (t == NULL || t->fd == SEER_INVALID_SOCKET) /* a replayed connection has none */
    return;
  if (timeout_ms < 0)
    timeout_ms = SEER_TRANSPORT_DEFAULT_TIMEOUT_MS;
  seer_sock_set_io_timeout(t->fd, timeout_ms);
}

void seer_transport_set_keepalive(SeerTransport *t, int idle_s)
{
  if (t != NULL && idle_s > 0 && t->fd != SEER_INVALID_SOCKET)
    seer_sock_set_keepalive(t->fd, idle_s);
}

SeerStatus seer_transport_send_oob(SeerTransport *t)
{
  if (t == NULL)
    return SEER_EPARAM;
  if (t->ssl != NULL)
    return SEER_ENOTIMPL;
  if (seer_wire_replaying())
    return seer_wire_replay_oob(t->wire_id);
  seer_wire_event(t->wire_id, "OOB");
  return send(t->fd, "!", 1, MSG_OOB) == 1 ? SEER_OK : SEER_EIO;
}

int seer_transport_wait_readable(SeerTransport *t, int timeout_ms)
{
  if (t == NULL)
    return -1;
  if (seer_wire_replaying())
    return seer_wire_replay_wait(t->wire_id);
  if (t->ssl != NULL && SSL_pending(t->ssl) > 0)
    return 1; /* already decrypted, the socket may be quiet */
  seer_pollfd pfd = {.fd = t->fd, .events = POLLIN};
  int rc;
  do {
    rc = seer_poll(&pfd, 1, timeout_ms);
  } while (rc < 0 && seer_sock_errno() == SEER_EINTR);
  if (rc == 0)
    seer_wire_event(t->wire_id, "WAIT0"); /* nothing came in time */
  return rc > 0 ? 1 : (rc == 0 ? 0 : -1);
}

/* The most recent OpenSSL error string (for logging), or a fallback. */
static const char *ssl_err(void)
{
  unsigned long e = ERR_peek_last_error();
  return e ? ERR_error_string(e, NULL) : "TLS error";
}

/* Restore blocking mode and arm SO_RCVTIMEO / SO_SNDTIMEO on the socket. */
static void arm_io_timeout(seer_socket_t fd, int timeout_ms)
{
  (void)seer_sock_set_nonblocking(fd, 0);
  seer_sock_set_io_timeout(fd, timeout_ms);
}

/* Non-blocking connect to one resolved address, bounded by timeout_ms.
 * Returns a connected socket or SEER_INVALID_SOCKET, and then in *why the
 * socket error, SEER_ETIMEDOUT for a connect that never answered. */
static seer_socket_t connect_one(const struct addrinfo *ai, int timeout_ms, int *why)
{
  *why = 0;
  seer_socket_t fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
  if (fd == SEER_INVALID_SOCKET) {
    *why = seer_sock_errno();
    return SEER_INVALID_SOCKET;
  }
  seer_sock_nosigpipe(fd);

  if (seer_sock_set_nonblocking(fd, 1) != 0) {
    *why = seer_sock_errno();
    seer_closesocket(fd);
    return SEER_INVALID_SOCKET;
  }

  int rc;
  do {
    rc = connect(fd, ai->ai_addr, (socklen_t)ai->ai_addrlen);
  } while (rc < 0 && seer_sock_errno() == SEER_EINTR);

  if (rc < 0 && seer_sock_errno() == SEER_EINPROGRESS) {
    seer_pollfd pfd = {.fd = fd, .events = POLLOUT};
    do {
      rc = seer_poll(&pfd, 1, timeout_ms);
    } while (rc < 0 && seer_sock_errno() == SEER_EINTR);

    if (rc <= 0) { /* timed out (0) or poll error (<0) */
      *why = rc == 0 ? SEER_ETIMEDOUT : seer_sock_errno();
      seer_closesocket(fd);
      return SEER_INVALID_SOCKET;
    }
    int err = 0;
    if (seer_sock_so_error(fd, &err) != 0 || err != 0) {
      *why = err ? err : seer_sock_errno();
      seer_closesocket(fd);
      return SEER_INVALID_SOCKET;
    }
  } else if (rc < 0) {
    *why = seer_sock_errno();
    seer_closesocket(fd);
    return SEER_INVALID_SOCKET;
  }

  arm_io_timeout(fd, timeout_ms);
  return fd;
}

SeerStatus seer_transport_connect(const char *host, uint16_t port, int timeout_ms,
                                  SeerTransport **out)
{
  return seer_transport_connect_diag(host, port, timeout_ms, out, NULL, 0);
}

/* A connect failure as the user reads it: the address and the cause. */
static void connect_error(char *err, size_t errlen, const char *host, uint16_t port, int why,
                          int timeout_ms)
{
  if (err == NULL || errlen == 0)
    return;
  const char *fmt = strchr(host, ':') != NULL ? "[%s]:%u" : "%s:%u"; /* IPv6 */
  char addr[300];
  snprintf(addr, sizeof addr, fmt, host, (unsigned)port);
  if (why == SEER_ECONNREFUSED)
    snprintf(err, errlen, "connection to %s refused", addr);
  else if (why == SEER_ETIMEDOUT)
    snprintf(err, errlen, "connection to %s timed out after %d s", addr, timeout_ms / 1000);
  else
#ifdef _WIN32
    snprintf(err, errlen, "connection to %s failed (socket error %d)", addr, why);
#else
    snprintf(err, errlen, "connection to %s failed: %s", addr, strerror(why));
#endif
}

SeerStatus seer_transport_connect_diag(const char *host, uint16_t port, int timeout_ms,
                                       SeerTransport **out, char *err, size_t errlen)
{
  if (err != NULL && errlen > 0)
    err[0] = '\0';
  if (host == NULL || out == NULL)
    return SEER_EPARAM;
  *out = NULL;
  if (timeout_ms <= 0)
    timeout_ms = SEER_TRANSPORT_DEFAULT_TIMEOUT_MS;

  if (seer_wire_replaying()) { /* no socket: the record's next connect (#396) */
    unsigned id = 0;
    SeerStatus st = seer_wire_replay_connect(host, port, &id, err, errlen);
    if (st != SEER_OK)
      return st;
    SeerTransport *t = calloc(1, sizeof *t);
    if (t == NULL)
      return SEER_ENOMEM;
    t->fd = SEER_INVALID_SOCKET;
    t->wire_id = id;
    *out = t;
    return SEER_OK;
  }

  if (seer_net_init() != 0) {
    seer_log(SEER_LOG_ERROR, "transport: network stack init failed");
    if (err != NULL && errlen > 0)
      snprintf(err, errlen, "the network stack failed to start");
    return SEER_EIO;
  }

  char portstr[6];
  snprintf(portstr, sizeof portstr, "%u", (unsigned)port);

  struct addrinfo hints = {
      .ai_family = AF_UNSPEC,
      .ai_socktype = SOCK_STREAM,
  };
  struct addrinfo *res = NULL;
  int gai = getaddrinfo(host, portstr, &hints, &res);
  if (gai != 0) {
    seer_log(SEER_LOG_ERROR, "transport: resolve %s:%u failed: %s", host, (unsigned)port,
             gai_strerror(gai));
    if (err != NULL && errlen > 0)
      snprintf(err, errlen, "cannot resolve host '%s': %s", host, gai_strerror(gai));
    return SEER_EIO;
  }

  /* Each address the name resolves to; the error reported is the first's. */
  seer_socket_t fd = SEER_INVALID_SOCKET;
  int first_why = 0;
  for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
    int why = 0;
    fd = connect_one(ai, timeout_ms, &why);
    if (fd != SEER_INVALID_SOCKET)
      break;
    if (first_why == 0)
      first_why = why;
  }
  freeaddrinfo(res);

  if (fd == SEER_INVALID_SOCKET) {
    (void)seer_wire_connect(host, port, 0);
    connect_error(err, errlen, host, port, first_why, timeout_ms);
    seer_log(SEER_LOG_ERROR, "transport: %s", err != NULL && err[0] ? err : "connect failed");
    return first_why == SEER_ETIMEDOUT ? SEER_ETIMEOUT : SEER_EIO;
  }

  SeerTransport *t = calloc(1, sizeof *t);
  if (t == NULL) {
    seer_closesocket(fd);
    return SEER_ENOMEM;
  }
  t->fd = fd;
  t->wire_id = seer_wire_connect(host, port, 1);
  *out = t;
  seer_log(SEER_LOG_INFO, "transport: connected to %s:%u", host, (unsigned)port);
  return SEER_OK;
}

/* Is host an IPv4 or IPv6 literal rather than a DNS name? */
static bool host_is_ip(const char *host)
{
  unsigned char a[16];
  return inet_pton(AF_INET, host, a) == 1 || inet_pton(AF_INET6, host, a) == 1;
}

/* The name the server's certificate must match: its DNS SANs for a host
 * name, its IP SANs for an address literal. OpenSSL 4.0 deprecates
 * SSL_set1_host (#446), which took either; its replacements take one kind
 * each. Returns 1 on success, as the OpenSSL calls do. */
static int set_expected_peer(SSL *ssl, const char *host, bool ip)
{
#if OPENSSL_VERSION_NUMBER >= 0x40000000L
  return ip ? SSL_set1_ipaddr(ssl, host) : SSL_set1_dnsname(ssl, host);
#else
  (void)ip;
  return SSL_set1_host(ssl, host);
#endif
}

SeerStatus seer_transport_start_tls(SeerTransport *t, const char *sni_host, const char *ca_file,
                                    int verify)
{
  if (t == NULL)
    return SEER_EPARAM;
  if (t->ssl != NULL)
    return SEER_OK; /* already wrapped */
  if (seer_wire_replaying())
    return SEER_ENOTIMPL; /* a corpus run has no TLS leg */

  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  if (ctx == NULL) {
    seer_log(SEER_LOG_ERROR, "transport: SSL_CTX_new failed: %s", ssl_err());
    return SEER_EIO;
  }
  SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

  if (verify) {
    if (ca_file != NULL) {
      if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1) {
        seer_log(SEER_LOG_ERROR, "transport: cannot load CA %s: %s", ca_file, ssl_err());
        SSL_CTX_free(ctx);
        return SEER_EPARAM;
      }
    } else {
      SSL_CTX_set_default_verify_paths(ctx);
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  } else {
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
  }

  SSL *ssl = SSL_new(ctx);
  if (ssl == NULL) {
    seer_log(SEER_LOG_ERROR, "transport: SSL_new failed: %s", ssl_err());
    SSL_CTX_free(ctx);
    return SEER_EIO;
  }
  SSL_set_fd(ssl, (int)t->fd);
  if (sni_host != NULL && *sni_host) {
    bool ip = host_is_ip(sni_host);
    if (!ip)
      SSL_set_tlsext_host_name(ssl, sni_host); /* SNI: a host name only (RFC 6066) */
    /* Without the expected name the handshake would verify the chain but not
     * whose certificate it is, so failing to set it fails the connect. */
    if (verify && set_expected_peer(ssl, sni_host, ip) != 1) {
      seer_log(SEER_LOG_ERROR, "transport: cannot set the expected TLS peer %s: %s", sni_host,
               ssl_err());
      SSL_free(ssl);
      SSL_CTX_free(ctx);
      return SEER_EPARAM;
    }
  }

  int rc;
  SigpipeGuard g;
  for (;;) {
    sigpipe_block(&g);
    seer_sock_clear_errno();
    rc = SSL_connect(ssl);
    int se = seer_sock_errno();
    sigpipe_restore(&g);
    if (rc == 1)
      break;
    int e = SSL_get_error(ssl, rc);
    /* A server that never answers the handshake: the socket timeout ran out,
     * and retrying would wait it out forever (#403). */
    if ((e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE || e == SSL_ERROR_SYSCALL) &&
        seer_sock_timed_out(se)) {
      io_failed(t, "TLS handshake", se);
      SSL_free(ssl);
      SSL_CTX_free(ctx);
      return SEER_EIO;
    }
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
      continue; /* blocking fd: retry */
    seer_log(SEER_LOG_ERROR, "transport: TLS handshake failed: %s", ssl_err());
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return SEER_EIO;
  }
  t->ssl = ssl;
  t->ctx = ctx;
  seer_log(SEER_LOG_INFO, "transport: TLS established (%s, %s)", SSL_get_version(ssl),
           SSL_get_cipher(ssl));
  return SEER_OK;
}

SeerStatus seer_transport_restart_tls(SeerTransport *t, const char *sni_host, const char *ca_file,
                                      int verify)
{
  if (t == NULL)
    return SEER_EPARAM;
  if (t->ssl != NULL) {
    /* No SSL_shutdown: the listener has moved on from this session and wants
     * a ClientHello next, not a close_notify. The socket BIO doesn't own the
     * fd, so freeing it leaves the connection up. */
    SSL_free(t->ssl);
    t->ssl = NULL;
  }
  if (t->ctx != NULL) {
    SSL_CTX_free(t->ctx);
    t->ctx = NULL;
  }
  seer_log(SEER_LOG_DEBUG, "transport: renegotiating TLS on the same connection");
  return seer_transport_start_tls(t, sni_host, ca_file, verify);
}

void seer_transport_close(SeerTransport *t)
{
  if (t == NULL)
    return;
  if (seer_wire_replaying())
    seer_wire_replay_close(t->wire_id);
  seer_wire_event(t->wire_id, "CLOSE");
  if (t->ssl != NULL) {
    SigpipeGuard g;
    sigpipe_block(&g);
    SSL_shutdown(t->ssl);
    sigpipe_restore(&g);
    SSL_free(t->ssl);
  }
  if (t->ctx != NULL)
    SSL_CTX_free(t->ctx);
  if (t->fd != SEER_INVALID_SOCKET)
    seer_closesocket(t->fd);
  free(t);
}

SeerStatus seer_transport_write_all(SeerTransport *t, const void *buf, size_t len)
{
  if (t == NULL || (buf == NULL && len > 0))
    return SEER_EPARAM;
  if (seer_wire_replaying())
    return seer_wire_replay_send(t->wire_id, buf, len);

  const uint8_t *p = buf;
  size_t off = 0;
  while (off < len) {
    if (t->ssl != NULL) {
      SigpipeGuard g;
      sigpipe_block(&g);
      seer_sock_clear_errno();
      int n = SSL_write(t->ssl, p + off, (int)(len - off));
      int se = seer_sock_errno();
      sigpipe_restore(&g);
      if (n <= 0) {
        int e = SSL_get_error(t->ssl, n);
        /* As in the read: a WANT_* over a socket timeout that ran out fails
         * the write; any other is retried (#403). */
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE || e == SSL_ERROR_SYSCALL) {
          if (seer_sock_timed_out(se)) {
            io_failed(t, "TLS write", se);
            return SEER_EIO;
          }
          if (e != SSL_ERROR_SYSCALL)
            continue;
        }
        seer_log(SEER_LOG_ERROR, "transport: TLS write failed: %s", ssl_err());
        return SEER_EIO;
      }
      off += (size_t)n;
      continue;
    }
    ptrdiff_t n = seer_sock_send(t->fd, p + off, len - off);
    if (n < 0) {
      int se = seer_sock_errno();
      if (se == SEER_EINTR)
        continue;
      io_failed(t, "write", se);
      return SEER_EIO;
    }
    off += (size_t)n;
  }
  seer_wire_sent(t->wire_id, buf, len);
  return SEER_OK;
}

SeerStatus seer_transport_read_full(SeerTransport *t, void *buf, size_t len)
{
  if (t == NULL || (buf == NULL && len > 0))
    return SEER_EPARAM;
  if (seer_wire_replaying())
    return seer_wire_replay_recv(t->wire_id, buf, len);

  uint8_t *p = buf;
  size_t off = 0;
  while (off < len) {
    if (t->ssl != NULL) {
      seer_sock_clear_errno();
      int n = SSL_read(t->ssl, p + off, (int)(len - off));
      int se = seer_sock_errno();
      if (n <= 0) {
        int e = SSL_get_error(t->ssl, n);
        /* On this blocking socket a WANT_* means the socket timeout ran out
         * (EAGAIN underneath), or OpenSSL wants another go; only the first
         * fails the read. Retrying a timeout would wait it out again, and
         * again, past any login timeout (#403). */
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE || e == SSL_ERROR_SYSCALL) {
          if (seer_sock_timed_out(se)) {
            io_failed(t, "TLS read", se);
            seer_wire_event(t->wire_id, "RFAIL");
            return SEER_EIO;
          }
          if (e != SSL_ERROR_SYSCALL)
            continue;
        }
        if (e == SSL_ERROR_ZERO_RETURN)
          seer_log(SEER_LOG_ERROR,
                   "transport: TLS closed by peer "
                   "(wanted %zu bytes, got %zu)",
                   len, off);
        else
          seer_log(SEER_LOG_ERROR, "transport: TLS read failed: %s", ssl_err());
        seer_wire_event(t->wire_id, "RFAIL");
        return SEER_EIO;
      }
      off += (size_t)n;
      continue;
    }
    ptrdiff_t n = seer_sock_recv(t->fd, p + off, len - off);
    if (n < 0) {
      int se = seer_sock_errno();
      if (se == SEER_EINTR)
        continue;
      io_failed(t, "read", se);
      seer_wire_event(t->wire_id, "RFAIL");
      return SEER_EIO;
    }
    if (n == 0) {
      seer_log(SEER_LOG_ERROR,
               "transport: connection closed by peer "
               "(wanted %zu bytes, got %zu)",
               len, off);
      seer_wire_event(t->wire_id, "RFAIL");
      return SEER_EIO;
    }
    off += (size_t)n;
  }
  seer_wire_received(t->wire_id, buf, len);
  return SEER_OK;
}
