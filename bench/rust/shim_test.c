/*
 * shim_test.c: smoke test of librustls_shim.a (rustls_shim.h).
 *
 *   clang -O2 -I bench/rust bench/rust/shim_test.c OUTDIR/librustls_shim.a -o shim_test
 *   ./shim_test tests/certs        (directory holding ca.der, ed25519.der, ed25519.key.der)
 *
 * For X25519 and X25519MLKEM768: rls_setup, 100 timed rls_handshake calls (mean
 * microseconds), rls_records_setup, rls_records of 64 B / 16 KiB / 1 MiB checked
 * against the input.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "rustls_shim.h"

static uint8_t *read_file(const char *dir, const char *name, size_t *len) {
  char path[4096];
  snprintf(path, sizeof path, "%s/%s", dir, name);
  FILE *f = fopen(path, "rb");
  if (!f) { perror(path); exit(1); }
  fseek(f, 0, SEEK_END);
  long n = ftell(f);
  fseek(f, 0, SEEK_SET);
  uint8_t *buf = malloc((size_t)n);
  if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) { fprintf(stderr, "read %s failed\n", path); exit(1); }
  fclose(f);
  *len = (size_t)n;
  return buf;
}

static double now_us(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

#define CHECK(call)                                                        \
  do {                                                                     \
    int rc_ = (call);                                                      \
    if (rc_ != 0) {                                                        \
      fprintf(stderr, "FAIL %s: %s returned %d\n", gname, #call, rc_);     \
      return 1;                                                            \
    }                                                                      \
  } while (0)

int main(int argc, char **argv) {
  const char *dir = argc > 1 ? argv[1] : "tests/certs";
  size_t ca_len, cert_len, key_len;
  uint8_t *ca = read_file(dir, "ca.der", &ca_len);
  uint8_t *cert = read_file(dir, "ed25519.der", &cert_len);
  uint8_t *key = read_file(dir, "ed25519.key.der", &key_len);

  const size_t sizes[] = {64, 16 * 1024, 1024 * 1024};
  uint8_t *msg = malloc(1024 * 1024), *out = malloc(1024 * 1024);
  for (size_t i = 0; i < 1024 * 1024; i++) msg[i] = (uint8_t)(i * 131 + 7);

  const char *names[] = {"X25519", "X25519MLKEM768"};
  for (int group = 0; group <= 1; group++) {
    const char *gname = names[group];
    CHECK(rls_setup(group, cert, cert_len, key, key_len, ca, ca_len));

    const int n = 100;
    CHECK(rls_handshake()); /* warm-up, not timed */
    double t0 = now_us();
    for (int i = 0; i < n; i++) CHECK(rls_handshake());
    double t1 = now_us();
    printf("OK %-15s handshake: %d handshakes, mean %.1f us\n", gname, n, (t1 - t0) / n);

    CHECK(rls_records_setup());
    for (size_t s = 0; s < sizeof sizes / sizeof sizes[0]; s++) {
      size_t len = sizes[s];
      for (int rep = 0; rep < 3; rep++) { /* repeat: the pair keeps working */
        memset(out, 0, len);
        double r0 = now_us();
        CHECK(rls_records(msg, len, out));
        double r1 = now_us();
        if (memcmp(out, msg, len) != 0) {
          fprintf(stderr, "FAIL %s: rls_records %zu bytes: out != msg\n", gname, len);
          return 1;
        }
        if (rep == 2)
          printf("OK %-15s records %7zu B: out == msg (%.1f us for seal+open)\n", gname, len, r1 - r0);
      }
    }
    rls_free();
  }

  /* error paths */
  if (rls_handshake() != RLS_E_NOT_SETUP) { fprintf(stderr, "FAIL: handshake after free\n"); return 1; }
  if (rls_setup(7, cert, cert_len, key, key_len, ca, ca_len) != RLS_E_ARG) { fprintf(stderr, "FAIL: bad group\n"); return 1; }
  printf("OK error paths\n");
  free(ca); free(cert); free(key); free(msg); free(out);
  return 0;
}
