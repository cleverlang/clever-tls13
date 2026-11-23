/* A TCP front end for the engine, for live interop tests (tests/interop.sh): one
 * connection, blocking sockets, the engine's sans-I/O calls in between. Entropy from
 * arc4random_buf (the OS CSPRNG).
 *
 *   tls_cli client --port P --anchor CA.der [--name HOST] [--groups G] [--shares S]
 *                  [--now UNIX] --message STR [--rev] [--key-update]
 *     Connects to 127.0.0.1:P, sends STR + "\n" and expects it back (reversed with --rev,
 *     as `openssl s_server -rev` answers); with --key-update then sends a KeyUpdate
 *     asking for the peer's and a second line ("after key update: STR"), expected back
 *     the same way. Then close_notify. Exit 0 when everything came back.
 *   tls_cli server --port P --cert CERT.der --seed SEED [--groups G] [--key-update]
 *     Accepts one connection and echoes every line; with --key-update it sends a
 *     KeyUpdate asking for the peer's after the first line. Ends at the client's
 *     close_notify (answered) or EOF. Exit 0 on a clean close after at least one line.
 *
 * G and S: 1 X25519, 2 X25519MLKEM768, 3 both (default 3; S defaults to G). The status
 * line on stderr names the group, whether a HelloRetryRequest happened, and alerts.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../tests/c/conn.h"

static int fd = -1;
static conn c;

static void die(const char *what) {
  uint64_t s = conn_status(&c);
  fprintf(stderr, "tls_cli: %s (status %llx, alert %u)\n", what, (unsigned long long)s, s < TLS13_ERR ? status_alert(s) : 0);
  exit(1);
}

static void flush_out(void) {
  uint8_t buf[65536];
  for (;;) {
    uint64_t n = conn_output(&c, buf, sizeof buf);
    if (n >= TLS13_ERR) die("output");
    if (n == 0) return;
    for (uint64_t off = 0; off < n;) {
      ssize_t w = send(fd, buf + off, n - off, 0);
      if (w < 0) { if (errno == EINTR) continue; die("send"); }
      off += (uint64_t)w;
    }
  }
}

/* feeds received bytes; collects application data into app; 0 on EOF */
static uint8_t app[1 << 20];
static size_t app_n;
static uint8_t pend[1 << 17];
static size_t pend_n;

static int pump_once(void) {
  if (pend_n == 0) {
    ssize_t r = recv(fd, pend, sizeof pend, 0);
    if (r < 0) { if (errno == EINTR) return 1; die("recv"); }
    if (r == 0) return 0;
    pend_n = (size_t)r;
  }
  for (;;) {
    uint64_t used = conn_feed(&c, pend, pend_n);
    if (used >= TLS13_ERR) die("feed");
    memmove(pend, pend + used, pend_n - used);
    pend_n -= used;
    uint64_t got = conn_read(&c, app + app_n, sizeof app - app_n);
    if (got >= TLS13_ERR) die("read");
    app_n += got;
    flush_out();
    uint64_t s = conn_status(&c);
    if (s & ST_FAILED) die("fatal alert");
    if ((s & ST_CLOSED_RECV) || (!used && !got)) break;
  }
  return 1;
}

static void send_app(const uint8_t *p, size_t n) {
  size_t off = 0;
  while (off < n) {
    uint64_t k = conn_write(&c, p + off, n - off);
    if (k >= TLS13_ERR) die("write");
    off += k;
    flush_out();
  }
}

/* waits for a whole line of application data; returns its length (with "\n") */
static size_t wait_line(void) {
  for (;;) {
    uint8_t *nl = memchr(app, '\n', app_n);
    if (nl) return (size_t)(nl - app) + 1;
    if (conn_status(&c) & ST_CLOSED_RECV) die("closed before a line");
    if (!pump_once()) die("EOF before a line");
  }
}

static void eat(size_t n) { memmove(app, app + n, app_n - n); app_n -= n; }

static void report(const char *who) {
  uint64_t s = conn_status(&c);
  fprintf(stderr, "tls_cli %s: handshake done, group 0x%04x%s, server signature 0x%04x\n", who, status_group(s),
          (s & ST_HRR) ? " after HelloRetryRequest" : "", (unsigned)((s >> 40) & 0xFFFF));
}

static void exchange(const char *line, int rev) {
  size_t n = strlen(line);
  char want[4096];
  if (n + 2 > sizeof want) die("message too long");
  for (size_t i = 0; i < n; i++) want[i] = rev ? line[n - 1 - i] : line[i];
  want[n] = '\n';
  char buf[4096];
  memcpy(buf, line, n); buf[n] = '\n';
  send_app((const uint8_t *)buf, n + 1);
  size_t got = wait_line();
  if (got != n + 1 || memcmp(app, want, n + 1) != 0) {
    fprintf(stderr, "tls_cli client: unexpected reply '%.*s'\n", (int)got, (const char *)app);
    exit(1);
  }
  fprintf(stderr, "tls_cli client: echo ok: %.*s", (int)got, (const char *)app);
  eat(got);
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  if (argc < 2) { fprintf(stderr, "usage: tls_cli client|server ...\n"); return 2; }
  int server = strcmp(argv[1], "server") == 0;
  int port = 0, rev = 0, ku = 0;
  unsigned groups = 3, shares = 0;
  unsigned long long now = 0;
  const char *anchor = NULL, *name = "", *message = NULL, *cert = NULL, *seedp = NULL;
  for (int i = 2; i < argc; i++) {
    const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
    if (!strcmp(a, "--port") && v) { port = atoi(v); i++; }
    else if (!strcmp(a, "--anchor") && v) { anchor = v; i++; }
    else if (!strcmp(a, "--name") && v) { name = v; i++; }
    else if (!strcmp(a, "--groups") && v) { groups = (unsigned)atoi(v); i++; }
    else if (!strcmp(a, "--shares") && v) { shares = (unsigned)atoi(v); i++; }
    else if (!strcmp(a, "--now") && v) { now = strtoull(v, NULL, 10); i++; }
    else if (!strcmp(a, "--message") && v) { message = v; i++; }
    else if (!strcmp(a, "--cert") && v) { cert = v; i++; }
    else if (!strcmp(a, "--seed") && v) { seedp = v; i++; }
    else if (!strcmp(a, "--rev")) rev = 1;
    else if (!strcmp(a, "--key-update")) ku = 1;
    else { fprintf(stderr, "tls_cli: unknown argument %s\n", a); return 2; }
  }
  if (!shares) shares = groups;
  conn_alloc(&c);
  uint8_t ent[160];
  arc4random_buf(ent, sizeof ent);
  struct sockaddr_in sa = {0};
  sa.sin_family = AF_INET;
  sa.sin_port = htons((uint16_t)port);
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int one = 1;
  if (!server) {
    if (!anchor || !message) { fprintf(stderr, "tls_cli client: --anchor and --message are required\n"); return 2; }
    size_t an;
    uint8_t *a = read_file(anchor, &an);
    uint64_t r = tls13_client_new(c.st, c.sl, c.wk, c.wl, c.ks, ent, sizeof ent, (const uint8_t *)name, strlen(name), a,
                                  an, groups, shares, now);
    if (r) { fprintf(stderr, "tls_cli client: client_new %llx\n", (unsigned long long)r); return 1; }
    fd = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) { perror("connect"); return 1; }
    flush_out();
    while (!(conn_status(&c) & ST_HS_DONE)) if (!pump_once()) die("EOF in handshake");
    report("client");
    exchange(message, rev);
    if (ku) {
      if (conn_key_update(&c, 1) != 0) die("key_update");
      flush_out();
      char second[3000];
      snprintf(second, sizeof second, "after key update: %s", message);
      exchange(second, rev);
    }
    conn_close(&c);
    flush_out();
    shutdown(fd, SHUT_WR);
    while (!(conn_status(&c) & ST_CLOSED_RECV)) if (!pump_once()) break;
    fprintf(stderr, "tls_cli client: closed%s\n", (conn_status(&c) & ST_CLOSED_RECV) ? " (close_notify received)" : " (EOF)");
    return 0;
  }
  if (!cert || !seedp) { fprintf(stderr, "tls_cli server: --cert and --seed are required\n"); return 2; }
  size_t cn, sn;
  uint8_t *cd = read_file(cert, &cn), *sd = read_file(seedp, &sn);
  if (sn != 32) { fprintf(stderr, "tls_cli server: the seed must be 32 bytes\n"); return 2; }
  uint8_t key[64];
  tls13_server_key(key, sd);
  uint64_t r = tls13_server_new(c.st, c.sl, c.wk, c.wl, c.ks, ent, sizeof ent, cd, cn, key, groups);
  if (r) { fprintf(stderr, "tls_cli server: server_new %llx\n", (unsigned long long)r); return 1; }
  int ls = socket(AF_INET, SOCK_STREAM, 0);
  setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  if (bind(ls, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(ls, 1) != 0) { perror("bind/listen"); return 1; }
  fd = accept(ls, NULL, NULL);
  if (fd < 0) { perror("accept"); return 1; }
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  int lines = 0, reported = 0;
  for (;;) {
    int more = pump_once();
    uint64_t s = conn_status(&c);
    if ((s & ST_HS_DONE) && !reported) { report("server"); reported = 1; }
    for (;;) {
      uint8_t *nl = memchr(app, '\n', app_n);
      if (!nl) break;
      size_t n = (size_t)(nl - app) + 1;
      fprintf(stderr, "tls_cli server: line: %.*s", (int)n, (const char *)app);
      send_app(app, n);
      eat(n);
      lines++;
      if (ku && lines == 1) {
        if (conn_key_update(&c, 1) != 0) die("key_update");
        flush_out();
        fprintf(stderr, "tls_cli server: sent KeyUpdate(update_requested)\n");
      }
    }
    if (s & ST_CLOSED_RECV) {
      conn_close(&c);
      flush_out();
      fprintf(stderr, "tls_cli server: close_notify received and answered\n");
      break;
    }
    if (!more) { fprintf(stderr, "tls_cli server: EOF\n"); break; }
  }
  close(fd);
  return lines > 0 && reported ? 0 : 1;
}
