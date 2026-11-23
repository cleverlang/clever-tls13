/* Build (from the repo root):
 *   mkdir -p out && clang -O3 -mcpu=native -Wall -Wextra bench/c/ossl_test.c bench/c/ossl.c -I/opt/homebrew/include -L/opt/homebrew/lib -lssl -lcrypto -o out/ossl_test
 * Run (from the repo root): out/ossl_test [CERTS_DIR]   (default: tests/certs)
 *
 * Test and quick benchmark of the OpenSSL side (ossl.c): for each group (X25519,
 * X25519MLKEM768): setup, 200 timed handshakes, one kept connection and timed record
 * round trips (one seal + one open) of 64 B, 1 KiB, 16 KiB and 1 MiB. Times are thread
 * CPU time (CLOCK_THREAD_CPUTIME_ID). Exits non-zero on any failure. */
#include "ossl.h"

#include <openssl/crypto.h>
#include <openssl/opensslv.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define HANDSHAKES 200
#define HS_WARMUP 10

static double cpu_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void fill(uint8_t *p, size_t n, uint64_t seed)
{
    uint64_t x = seed | 1;
    for (size_t i = 0; i < n; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        p[i] = (uint8_t)(x >> 24);
    }
}

static int run_group(int group, const char *cert, const char *key, const char *ca,
                     uint8_t *msg, uint8_t *out)
{
    static const char *const names[2] = {"X25519", "X25519MLKEM768"};
    static const size_t sizes[4] = {64, 1024, 16384, (size_t)1 << 20};
    struct oss_info info;
    double t0, t1;

    printf("group %d (%s)\n", group, names[group]);
    if (oss_setup(group, cert, key, ca)) {
        printf("  FAIL oss_setup\n");
        return -1;
    }

    for (int i = 0; i < HS_WARMUP; i++)
        if (oss_handshake()) {
            printf("  FAIL oss_handshake (warm-up %d)\n", i);
            return -1;
        }
    t0 = cpu_now();
    for (int i = 0; i < HANDSHAKES; i++)
        if (oss_handshake()) {
            printf("  FAIL oss_handshake %d\n", i);
            return -1;
        }
    t1 = cpu_now();
    printf("  handshake: %d x, mean %.1f us CPU per handshake\n", HANDSHAKES,
           (t1 - t0) * 1e6 / HANDSHAKES);

    if (oss_records_setup()) {
        printf("  FAIL oss_records_setup\n");
        return -1;
    }
    if (oss_negotiated(&info)) {
        printf("  FAIL negotiated parameters: version %s, cipher %s, group %s (id 0x%x)\n",
               info.version ? info.version : "?", info.cipher ? info.cipher : "?",
               info.group ? info.group : "?", (unsigned)info.group_id);
        return -1;
    }
    printf("  negotiated: %s, cipher %s, group %s (SSL_get_negotiated_group 0x%x), "
           "peer name %s, middlebox compat %s\n",
           info.version, info.cipher, info.group, (unsigned)info.group_id,
           info.peername ? info.peername : "?", info.middlebox_compat ? "on" : "off");

    for (int k = 0; k < 4; k++) {
        size_t len = sizes[k];
        /* At least a few hundred iterations, more for small sizes (about 64 MiB). */
        size_t iters = ((size_t)64 << 20) / len;
        if (iters < 300)
            iters = 300;
        if (iters > 20000)
            iters = 20000;

        fill(msg, len, 0x9e3779b97f4a7c15ULL + len);
        for (int w = 0; w < 5; w++) { /* warm-up, every result checked */
            memset(out, 0, len);
            if (oss_records(msg, len, out) || memcmp(out, msg, len) != 0) {
                printf("  FAIL oss_records %zu B (warm-up %d)\n", len, w);
                return -1;
            }
        }
        memset(out, 0, len);
        t0 = cpu_now();
        for (size_t i = 0; i < iters; i++)
            if (oss_records(msg, len, out)) {
                printf("  FAIL oss_records %zu B (iteration %zu)\n", len, i);
                return -1;
            }
        t1 = cpu_now();
        if (memcmp(out, msg, len) != 0) {
            printf("  FAIL oss_records %zu B: out != msg\n", len);
            return -1;
        }
        printf("  records %7zu B: %5zu x, %9.2f us per seal+open, %8.1f MB/s\n", len, iters,
               (t1 - t0) * 1e6 / (double)iters, (double)len * (double)iters / (t1 - t0) / 1e6);
    }
    oss_free();
    printf("  OK\n");
    return 0;
}

int main(int argc, char **argv)
{
    const char *dir = argc > 1 ? argv[1] : "tests/certs";
    char cert[4096], key[4096], ca[4096];
    uint8_t *msg = malloc(OSS_RECORDS_MAX), *out = malloc(OSS_RECORDS_MAX);
    int rc = 0;

    if (!msg || !out)
        return 2;
    snprintf(cert, sizeof cert, "%s/ed25519.pem", dir);
    snprintf(key, sizeof key, "%s/ed25519.key.pem", dir);
    snprintf(ca, sizeof ca, "%s/ca.pem", dir);
    printf("OpenSSL headers: %s; library: %s\n", OPENSSL_VERSION_TEXT,
           OpenSSL_version(OPENSSL_VERSION));
    for (int g = 0; g < 2; g++)
        if (run_group(g, cert, key, ca, msg, out))
            rc = 1;
    oss_free();
    free(msg);
    free(out);
    printf(rc ? "FAIL\n" : "OK\n");
    return rc;
}
