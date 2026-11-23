/* link: OUTDIR/librustls_shim.a only. No extra frameworks or libraries are needed on macOS (clang adds libSystem; aws-lc is bundled in the .a). */
/*
 * rustls_shim.h: C API of bench/rust (librustls_shim.a), the rustls side of the
 * clever-tls13 comparison benchmarks.
 *
 * rustls 0.23.46 with the aws-lc-rs 1.19.0 crypto provider. Every configuration is
 * TLS 1.3 only, cipher suite TLS13_CHACHA20_POLY1305_SHA256 only, exactly one key
 * exchange group, no session resumption (the server sends no tickets and keeps no
 * session cache, the client stores no sessions), no client authentication. The
 * client verifies the server certificate against exactly one trusted CA (normal
 * webpki path validation) for the server name "localhost".
 *
 * Build: tools/heavy.sh bench/rust/build.sh OUTDIR   (writes OUTDIR/librustls_shim.a)
 * Link:  clang -O2 prog.c -I bench/rust OUTDIR/librustls_shim.a -o prog
 *
 * Single-threaded use only: the state (configs, transfer buffer, the connected pair
 * of rls_records) lives in one process-global slot. All functions return 0 on
 * success and a nonzero RLS_E_* code on error.
 */
#ifndef RUSTLS_SHIM_H
#define RUSTLS_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* rls_setup group argument */
#define RLS_GROUP_X25519 0
#define RLS_GROUP_X25519MLKEM768 1

/* error codes */
#define RLS_E_ARG 1           /* null pointer / empty buffer / unknown group */
#define RLS_E_CLIENT_CONFIG 2 /* building the client config failed (bad CA DER) */
#define RLS_E_SERVER_CONFIG 3 /* building the server config failed (bad cert/key DER) */
#define RLS_E_NOT_SETUP 4     /* rls_setup (or rls_records_setup) not called */
#define RLS_E_TLS 5           /* rustls reported an error */
#define RLS_E_STUCK 6         /* no progress: handshake stalled / plaintext short */

/*
 * Builds and stores a client config and a server config for `group`
 * (RLS_GROUP_X25519 or RLS_GROUP_X25519MLKEM768).
 *   cert_der: the server certificate (leaf only, DER), sent as the whole chain
 *   key_der:  its private key (PKCS#8, DER)
 *   ca_der:   the one CA certificate (DER) the client trusts
 * Replaces any previous state (including a pair from rls_records_setup).
 */
int rls_setup(int group, const uint8_t *cert_der, size_t cert_len,
              const uint8_t *key_der, size_t key_len,
              const uint8_t *ca_der, size_t ca_len);

/*
 * One complete TLS 1.3 handshake fully in memory: a new ClientConnection
 * ("localhost") and ServerConnection from the stored configs, bytes pumped between
 * them (write_tls into a reused buffer, read_tls + process_new_packets on the other
 * side) until neither is handshaking and nothing remains to transfer. Both
 * connections are dropped before returning. The timed unit of the handshake
 * benchmark.
 */
int rls_handshake(void);

/*
 * Creates and stores one connected pair (handshake completed as in rls_handshake)
 * for rls_records. Replaces any previous pair.
 */
int rls_records_setup(void);

/*
 * The stored client writes `len` bytes of application data from `msg`
 * (writer().write_all: all records sealed into its outgoing buffer), the bytes are
 * moved to the stored server, which processes them and reads exactly `len` bytes of
 * plaintext into `out`. One seal plus one open of `len` bytes, in as many 16 KiB
 * records as that takes (len up to 1 MiB and beyond). `out` must hold `len` bytes.
 * The release build does not compare out with msg; the caller checks.
 */
int rls_records(const uint8_t *msg, size_t len, uint8_t *out);

/* Frees everything rls_setup / rls_records_setup stored. */
void rls_free(void);

#ifdef __cplusplus
}
#endif

#endif /* RUSTLS_SHIM_H */
