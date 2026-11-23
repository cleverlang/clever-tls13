/* OpenSSL side of the in-process TLS 1.3 benchmark.
 *
 * Single-threaded; all state lives in statics inside ossl.c. Configuration (both
 * contexts): TLS 1.3 only, TLS_CHACHA20_POLY1305_SHA256 only, exactly one key
 * exchange group (0 = X25519, 1 = X25519MLKEM768), no session resumption (no tickets,
 * session cache off), Ed25519 server certificate, client verifies the server against
 * a store holding only the given CA, with host name "localhost" and SNI "localhost".
 * No client authentication.
 *
 * This header does not include any OpenSSL header. */
#ifndef CLEVER_BENCH_OSSL_H
#define CLEVER_BENCH_OSSL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Creates the client and server SSL_CTX. group: 0 = X25519, 1 = X25519MLKEM768.
 * cert_pem / key_pem: server certificate (chain) and private key (PEM files);
 * ca_pem: the only trust anchor of the client. Returns 0 on success. Calling it
 * again replaces the previous contexts (and frees any kept record pair). */
int oss_setup(int group, const char *cert_pem, const char *key_pem, const char *ca_pem);

/* One complete in-memory TLS 1.3 handshake: new client SSL + new server SSL over a
 * reused BIO pair, driven until both finish, then both SSLs are freed.
 * Returns 0 on success. This is the timed unit of the handshake benchmark. */
int oss_handshake(void);

/* Creates and keeps one connected client/server pair (handshake done). 0 on success. */
int oss_records_setup(void);

/* On the kept pair: the client writes all len bytes (OpenSSL splits them into records
 * of at most 16 KiB of plaintext), the bytes move to the server, the server reads
 * exactly len bytes into out. len <= OSS_RECORDS_MAX. Returns 0 on success. The
 * caller checks out against msg. */
#define OSS_RECORDS_MAX ((size_t)1 << 20)
int oss_records(const uint8_t *msg, size_t len, uint8_t *out);

/* Frees everything created by oss_setup / oss_records_setup. */
void oss_free(void);

/* Not part of the timed API (for tests): what the kept record pair (oss_records_setup)
 * negotiated, as reported by OpenSSL on the client side. */
struct oss_info {
    const char *version;   /* SSL_get_version */
    const char *cipher;    /* SSL_CIPHER_get_name(SSL_get_current_cipher) */
    const char *group;     /* SSL_get0_group_name */
    int group_id;          /* SSL_get_negotiated_group */
    const char *peername;  /* SSL_get0_peername: the certificate name that matched */
    int middlebox_compat;  /* SSL_OP_ENABLE_MIDDLEBOX_COMPAT set on the client */
};
/* Fills *info and returns 0 if both ends negotiated TLS 1.3, the configured group and
 * TLS_CHACHA20_POLY1305_SHA256, and the client's verification of the server passed. */
int oss_negotiated(struct oss_info *info);

#ifdef __cplusplus
}
#endif

#endif
