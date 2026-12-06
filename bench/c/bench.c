/* The in-process benchmark: Clever (dist/clever_tls13.c), OpenSSL 4.1.0 (bench/c/ossl.c,
 * libssl over a BIO pair) and rustls 0.23.46 with aws-lc-rs (bench/rust, librustls_shim.a),
 * in one process on the same certificates and inputs. All three: TLS 1.3 only,
 * one cipher suite (BENCH_SUITE: aes, the default, TLS_AES_128_GCM_SHA256; or chacha,
 * TLS_CHACHA20_POLY1305_SHA256), one key exchange group, an Ed25519 server certificate
 * issued by an Ed25519 CA, the client verifying it for "localhost", no resumption.
 * Two Clever engines always agree on AES-128-GCM (the client lists it first and the server
 * takes the client's order), so with BENCH_SUITE=chacha the records workload is skipped.
 *
 *   bench ROUNDS MS CERTDIR [handshake|records|all]
 *
 * Workloads:
 *   handshake GROUP   one complete handshake in memory: a new client and server, every
 *                     flight moved between them, both finished (the server's certificate
 *                     verified, both Finished checked); time per handshake
 *   records N         on one connected pair: the client writes N bytes (records of up to
 *                     16 KiB), the bytes move to the server, the server reads all N
 *                     (seal + open); throughput in MB/s of application data
 * Every output is checked before timing (the handshake completed; the bytes read are the
 * bytes written). Then ROUNDS rounds: in each, the implementations take turns (the order
 * rotates every round), each running back to back for about MS milliseconds of thread CPU
 * time, the clock read once per batch of calls (a batch lasts about a millisecond: the
 * clock's own cost stays out of short calls). A workload's figure per implementation is the median over rounds; a ratio is the
 * median over rounds of other's time / Clever's time, so above 1 Clever is faster.
 *
 * Clever's entropy comes from arc4random_buf (the OS CSPRNG), as OpenSSL's and rustls's
 * from their own CSPRNGs: its cost is in the figures of all three.
 */
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/qos.h>
#include <time.h>

#include "conn.h"
#include "ossl.h"
#include "rustls_shim.h"

static double now(void) {
  struct timespec t;
  clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
  return (double)t.tv_sec + (double)t.tv_nsec * 1e-9;
}
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return x < y ? -1 : x > y; }
static double median(double *v, int n) { qsort(v, (size_t)n, sizeof *v, cmpd); return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2; }

static uint8_t *ca_der, *cert_der, *key_der, *seed;
static size_t ca_n, cert_n, key_n, seed_n;
static uint8_t skey[64];   /* tls13_server_key, made once (as the others load their key once) */

static char ca_pem[1024], cert_pem[1024], key_pem[1024];

#define K 3
static const char *names[K] = {"clever", "openssl", "rustls"};

/* ---- Clever ---- */

static conn hc, hs;                     /* handshake: reused buffers */
static conn rc, rs;                     /* the records pair */
static unsigned cl_groups;
static uint8_t xfer[1 << 17];
static double t_client, t_server;       /* thread time inside each side's calls */
static long n_hs;

/* moves a's output to b; reads b's application data into sink (when given) */
static int move(conn *a, conn *b, uint8_t *sink, size_t *got, size_t cap, int timed_a_client) {
  int moved = 0;
  for (;;) {
    double t0 = timed_a_client >= 0 ? now() : 0;
    uint64_t n = conn_output(a, xfer, sizeof xfer);
    if (timed_a_client >= 0) { double d = now() - t0; if (timed_a_client) t_client += d; else t_server += d; }
    if (n == 0 || n >= TLS13_ERR) return moved;
    moved = 1;
    for (uint64_t off = 0; off < n;) {
      double t1 = timed_a_client >= 0 ? now() : 0;
      uint64_t u = conn_feed(b, xfer + off, n - off);
      if (timed_a_client >= 0) { double d = now() - t1; if (timed_a_client) t_server += d; else t_client += d; }
      if (u >= TLS13_ERR) return -1;
      off += u;
      if (sink) {
        uint64_t k;
        while ((k = conn_read(b, sink + *got, cap - *got)) > 0 && k < TLS13_ERR) *got += k;
      } else if (u == 0) {
        uint8_t tmp[64];
        while (conn_read(b, tmp, sizeof tmp)) {}
      }
    }
  }
}

static int cl_handshake(void) {
  uint8_t ent[320];
  arc4random_buf(ent, sizeof ent);
  double t0 = now();
  if (tls13_server_new(hs.st, hs.sl, hs.wk, hs.wl, hs.ks, ent + 160, 160, cert_der, cert_n, skey, cl_groups)) return 1;
  double t1 = now();
  if (tls13_client_new(hc.st, hc.sl, hc.wk, hc.wl, hc.ks, ent, 160, (const uint8_t *)"localhost", 9, ca_der, ca_n,
                       cl_groups, cl_groups, 0)) return 1;
  double t2 = now();
  t_server += t1 - t0; t_client += t2 - t1;
  for (int i = 0; i < 8; i++) {
    int a = move(&hc, &hs, NULL, NULL, 0, 1), b = move(&hs, &hc, NULL, NULL, 0, 0);
    if (a < 0 || b < 0) return 1;
    if (!a && !b) break;
  }
  n_hs++;
  return !(conn_status(&hc) & conn_status(&hs) & ST_HS_DONE) || (conn_status(&hc) & ST_FAILED);
}

static int cl_records_setup(void) {
  uint8_t ent[320];
  arc4random_buf(ent, sizeof ent);
  if (tls13_server_new(rs.st, rs.sl, rs.wk, rs.wl, rs.ks, ent + 160, 160, cert_der, cert_n, skey, cl_groups)) return 1;
  if (tls13_client_new(rc.st, rc.sl, rc.wk, rc.wl, rc.ks, ent, 160, (const uint8_t *)"localhost", 9, ca_der, ca_n,
                       cl_groups, cl_groups, 0)) return 1;
  for (int i = 0; i < 8; i++) { move(&rc, &rs, NULL, NULL, 0, -1); move(&rs, &rc, NULL, NULL, 0, -1); }
  uint64_t s = conn_status(&rc);
  if (!(s & conn_status(&rs) & ST_HS_DONE)) return 1;
  if (!((s >> 56) & 1)) { printf("records: the Clever pair did not negotiate AES-128-GCM\n"); return 1; }
  return 0;
}

static int cl_records(const uint8_t *msg, size_t len, uint8_t *out) {
  size_t sent = 0, got = 0;
  while (got < len) {
    if (sent < len) {
      uint64_t k = conn_write(&rc, msg + sent, len - sent);
      if (k >= TLS13_ERR) return 1;
      sent += k;
    }
    if (move(&rc, &rs, out, &got, len, -1) < 0) return 1;
  }
  return 0;
}

/* ---- the workloads ---- */

static int suite_aes;                  /* BENCH_SUITE */
static int rounds, only = -1;          /* only: profile one implementation (BENCH_ONLY) */
static double ms;

/* calls f until about MS ms of thread time have passed, in batches; seconds per call */
static long batch[K];
static double timed(int i, int (*f)(void *), void *arg) {
  if (!batch[i]) {                      /* a batch of about 1 ms */
    long b = 1;
    for (;;) {
      double t0 = now();
      for (long k = 0; k < b; k++) f(arg);
      if (now() - t0 > 1e-3 || b > (1L << 24)) break;
      b *= 2;
    }
    batch[i] = b;
  }
  long calls = 0;
  double t0 = now(), t1;
  do {
    for (long k = 0; k < batch[i]; k++) f(arg);
    calls += batch[i];
    t1 = now();
  } while ((t1 - t0) * 1e3 < ms);
  return (t1 - t0) / (double)calls;
}

typedef int (*hs_fn)(void);
static int hs_call(void *f) { return ((hs_fn)f)(); }
static int os_hs(void) { return oss_handshake(); }
static int rl_hs(void) { return rls_handshake(); }

static void bench_handshake(int group) {
  const char *gname = group ? "X25519MLKEM768" : "X25519";
  cl_groups = group ? 2 : 1;
  if (oss_setup(group, cert_pem, key_pem, ca_pem) || rls_setup(group, cert_der, cert_n, key_der, key_n, ca_der, ca_n)) {
    printf("handshake %-16s setup FAILED\n", gname);
    return;
  }
  hs_fn f[K] = {cl_handshake, os_hs, rl_hs};
  for (int i = 0; i < K; i++) if (f[i]()) { printf("handshake %-16s %s: FAILED (check)\n", gname, names[i]); return; }
  double t[K][64], ratio[K][64], tc[64], ts[64];
  memset(batch, 0, sizeof batch);
  for (int rd = 0; rd < rounds; rd++) {
    double per[K] = {1, 1, 1};
    for (int s = 0; s < K; s++) {
      int i = (s + rd) % K;
      if (only >= 0 && i != only) continue;
      t_client = t_server = 0; n_hs = 0;
      per[i] = timed(i, hs_call, (void *)f[i]);
      if (i == 0) { tc[rd] = t_client / (double)n_hs * 1e6; ts[rd] = t_server / (double)n_hs * 1e6; }
    }
    for (int i = 0; i < K; i++) { t[i][rd] = per[i] * 1e6; ratio[i][rd] = per[i] / per[0]; }
  }
  printf("handshake %-16s", gname);
  for (int i = 0; i < K; i++) printf("  %s %8.1f", names[i], median(t[i], rounds));
  printf("  us |");
  for (int i = 1; i < K; i++) printf(" %s/clever %.3f", names[i], median(ratio[i], rounds));
  printf("  (clever: client %.1f us, server %.1f us)\n", median(tc, rounds), median(ts, rounds));
  fflush(stdout);
}

static size_t rec_n;
static const uint8_t *rec_msg;
static uint8_t *rec_out;
static int rec_clever(void *a) { (void)a; return cl_records(rec_msg, rec_n, rec_out); }
static int rec_openssl(void *a) { (void)a; return oss_records(rec_msg, rec_n, rec_out); }
static int rec_rustls(void *a) { (void)a; return rls_records(rec_msg, rec_n, rec_out); }

static void bench_records(size_t n) {
  static uint8_t *msg, *out;
  if (!msg) { msg = malloc(1 << 20); out = malloc(1 << 20); arc4random_buf(msg, 1 << 20); }
  cl_groups = 2;
  if (oss_setup(1, cert_pem, key_pem, ca_pem) || oss_records_setup() ||
      rls_setup(1, cert_der, cert_n, key_der, key_n, ca_der, ca_n) || rls_records_setup() || cl_records_setup()) {
    printf("records setup FAILED\n");
    return;
  }
  int (*f[K])(const uint8_t *, size_t, uint8_t *) = {cl_records, oss_records, NULL};
  double t[K][64], ratio[K][64];
  memset(batch, 0, sizeof batch);
  rec_n = n; rec_msg = msg; rec_out = out;
  for (int i = 0; i < K; i++) {
    memset(out, 0, n);
    int bad = i == 2 ? rls_records(msg, n, out) : f[i](msg, n, out);
    if (bad || memcmp(msg, out, n) != 0) { printf("records %7zu %s: FAILED (check)\n", n, names[i]); return; }
  }
  for (int rd = 0; rd < rounds; rd++) {
    double per[K] = {1, 1, 1};
    for (int s = 0; s < K; s++) {
      int i = (s + rd) % K;
      if (only >= 0 && i != only) continue;
      static int (*const rf[K])(void *) = {rec_clever, rec_openssl, rec_rustls};
      per[i] = timed(i, rf[i], NULL);
    }
    for (int i = 0; i < K; i++) { t[i][rd] = (double)n / per[i] / 1e6; ratio[i][rd] = per[i] / per[0]; }
  }
  printf("records %7zu B          ", n);
  for (int i = 0; i < K; i++) printf("  %s %8.0f", names[i], median(t[i], rounds));
  printf("  MB/s |");
  for (int i = 1; i < K; i++) printf(" %s/clever %.3f", names[i], median(ratio[i], rounds));
  printf("\n");
  fflush(stdout);
}

int main(int argc, char **argv) {
  if (argc < 4) { fprintf(stderr, "usage: bench ROUNDS MS CERTDIR [handshake|records|all]\n"); return 2; }
  pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
  rounds = atoi(argv[1]);
  if (getenv("BENCH_ONLY")) only = atoi(getenv("BENCH_ONLY"));
  if (rounds < 1 || rounds > 64) rounds = 15;
  ms = atof(argv[2]);
  const char *dir = argv[3], *what = argc > 4 ? argv[4] : "all";
  char p[1024];
  snprintf(p, sizeof p, "%s/ca.der", dir); ca_der = read_file(p, &ca_n);
  snprintf(p, sizeof p, "%s/ed25519.der", dir); cert_der = read_file(p, &cert_n);
  snprintf(p, sizeof p, "%s/ed25519.key.der", dir); key_der = read_file(p, &key_n);
  snprintf(p, sizeof p, "%s/ed25519.seed", dir); seed = read_file(p, &seed_n);
  tls13_server_key(skey, seed);
  snprintf(ca_pem, sizeof ca_pem, "%s/ca.pem", dir);
  snprintf(cert_pem, sizeof cert_pem, "%s/ed25519.pem", dir);
  snprintf(key_pem, sizeof key_pem, "%s/ed25519.key.pem", dir);

  if (!getenv("BENCH_SUITE")) setenv("BENCH_SUITE", "aes", 1);   /* read by ossl.c and the rustls shim */
  suite_aes = !strcasecmp(getenv("BENCH_SUITE"), "aes");
  printf("# suite %s\n", suite_aes ? "TLS_AES_128_GCM_SHA256" : "TLS_CHACHA20_POLY1305_SHA256");
  conn_alloc(&hc); conn_alloc(&hs); conn_alloc(&rc); conn_alloc(&rs);
  const char *g = getenv("BENCH_GROUP");         /* profiling: one group */
  if (!strcmp(what, "all") || !strcmp(what, "handshake")) {
    if (!g || atoi(g) == 0) bench_handshake(0);
    if (!g || atoi(g) == 1) bench_handshake(1);
  }
  if (!strcmp(what, "all") || !strcmp(what, "records")) {
    if (!suite_aes) { printf("records: skipped (BENCH_SUITE=chacha; two Clever engines agree on AES-128-GCM)\n"); return 0; }
    size_t sizes[] = {64, 1024, 16384, 1 << 20};
    const char *one = getenv("BENCH_SIZE");      /* profiling: one size */
    for (int i = 0; i < 4; i++) if (!one || (size_t)atol(one) == sizes[i]) bench_records(sizes[i]);
  }
  return 0;
}
