/* OpenSSL side of the in-process TLS 1.3 benchmark. See ossl.h.
 *
 * Transport: a BIO pair (BIO_new_bio_pair), i.e. two in-memory ring buffers, one per
 * direction. Every byte crosses it with exactly one copy in (the sender's SSL
 * BIO_write's its record buffer into the pair) and one copy out (the receiver's SSL
 * BIO_read's it into its record buffer); OpenSSL's own record buffers and the
 * plaintext copies around them are OpenSSL's work.
 *
 * Handshakes reuse one BIO pair for every handshake: each SSL gets an extra reference
 * to its end (BIO_up_ref before SSL_set_bio), so SSL_free drops that reference and the
 * pair, with its buffers, survives for the next handshake. A completed handshake
 * leaves both directions empty (the server sends no tickets, the client's Finished is
 * the last flight and the server reads all of it). */
#include "ossl.h"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>

#include <stdio.h>
#include <stdlib.h>
#include <strings.h>

static const char *const group_names[2] = {"X25519", "X25519MLKEM768"};
/* BENCH_SUITE=aes: TLS_AES_128_GCM_SHA256; otherwise TLS_CHACHA20_POLY1305_SHA256 */
static const char *suite(void)
{
    const char *e = getenv("BENCH_SUITE");
    return e && !strcasecmp(e, "aes") ? "TLS_AES_128_GCM_SHA256" : "TLS_CHACHA20_POLY1305_SHA256";
}
static const char host[] = "localhost";

static int g_group = -1;
static SSL_CTX *g_cctx, *g_sctx;
static BIO *g_hs_c, *g_hs_s;  /* handshake BIO pair: client end, server end */
static SSL *g_rc, *g_rs;      /* kept record pair (owns its own BIO pair) */

/* Client -> server buffer of the record pair: 1 MiB of plaintext is 64 records of
 * 16 KiB + 22 bytes (header 5, content type 1, tag 16), so one SSL_write of up to
 * OSS_RECORDS_MAX fits without blocking. Server -> client only carries the
 * handshake, the default size (17 KiB) is plenty. */
#define RECORDS_PIPE (OSS_RECORDS_MAX + ((size_t)64 << 10))

static void report(const char *what)
{
    fprintf(stderr, "ossl: %s failed\n", what);
    ERR_print_errors_fp(stderr);
}

static int ctx_common(SSL_CTX *ctx, int group)
{
    /* Middlebox compatibility mode (SSL_OP_ENABLE_MIDDLEBOX_COMPAT, a dummy
     * ChangeCipherSpec record from each side and a non-empty legacy session id) is
     * left at OpenSSL's default, which is on. */
    return SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION)
        && SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION)
        && SSL_CTX_set_ciphersuites(ctx, suite())
        && SSL_CTX_set1_groups_list(ctx, group_names[group])
        && SSL_CTX_set_num_tickets(ctx, 0)
        && (SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET) & SSL_OP_NO_TICKET)
        && (SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF), 1);
}

static void free_records(void)
{
    SSL_free(g_rc);
    SSL_free(g_rs);
    g_rc = g_rs = NULL;
}

static void free_hs_pair(void)
{
    BIO_free(g_hs_c);
    BIO_free(g_hs_s);
    g_hs_c = g_hs_s = NULL;
}

void oss_free(void)
{
    free_records();
    free_hs_pair();
    SSL_CTX_free(g_cctx);
    SSL_CTX_free(g_sctx);
    g_cctx = g_sctx = NULL;
    g_group = -1;
}

int oss_setup(int group, const char *cert_pem, const char *key_pem, const char *ca_pem)
{
    X509_STORE *store = NULL;

    oss_free();
    if (group < 0 || group > 1 || !cert_pem || !key_pem || !ca_pem)
        return -1;
    g_cctx = SSL_CTX_new(TLS_client_method());
    g_sctx = SSL_CTX_new(TLS_server_method());
    if (!g_cctx || !g_sctx) {
        report("SSL_CTX_new");
        goto fail;
    }
    if (!ctx_common(g_cctx, group) || !ctx_common(g_sctx, group)) {
        report("context configuration");
        goto fail;
    }

    /* Server: Ed25519 certificate and key, no client authentication. */
    if (SSL_CTX_use_certificate_chain_file(g_sctx, cert_pem) != 1
        || SSL_CTX_use_PrivateKey_file(g_sctx, key_pem, SSL_FILETYPE_PEM) != 1
        || SSL_CTX_check_private_key(g_sctx) != 1) {
        report("server certificate/key");
        goto fail;
    }
    SSL_CTX_set_verify(g_sctx, SSL_VERIFY_NONE, NULL);

    /* Client: a fresh store holding only the CA; the server must verify. */
    store = X509_STORE_new();
    if (!store || X509_STORE_load_file(store, ca_pem) != 1) {
        report("CA store");
        X509_STORE_free(store);
        goto fail;
    }
    SSL_CTX_set_cert_store(g_cctx, store); /* takes ownership */
    SSL_CTX_set_verify(g_cctx, SSL_VERIFY_PEER, NULL);

    if (BIO_new_bio_pair(&g_hs_c, 0, &g_hs_s, 0) != 1) {
        report("BIO_new_bio_pair");
        goto fail;
    }
    g_group = group;
    return 0;
fail:
    oss_free();
    return -1;
}

/* SSL objects for one connection, both ends attached to the given BIO pair ends
 * (each SSL takes over one reference of its BIO). */
static int new_pair(BIO *bc, BIO *bs, SSL **pc, SSL **ps)
{
    SSL *c = SSL_new(g_cctx), *s = SSL_new(g_sctx);

    if (!c || !s) {
        SSL_free(c);
        SSL_free(s);
        BIO_free(bc);
        BIO_free(bs);
        return -1;
    }
    SSL_set_bio(c, bc, bc);
    SSL_set_bio(s, bs, bs);
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    *pc = c;
    *ps = s;
    /* SNI and server host name check (SSL_set1_dnsname is OpenSSL 4's replacement of
     * the deprecated SSL_set1_host; same check). */
    if (!SSL_set_tlsext_host_name(c, host) || !SSL_set1_dnsname(c, host))
        return -1;
    return 0;
}

static int would_block(SSL *ssl, int r)
{
    int e = SSL_get_error(ssl, r);
    return e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE;
}

/* Alternate SSL_do_handshake until both ends are done: client (ClientHello), server
 * (ServerHello .. Finished), client (verifies, Finished: done), server (done). */
static int drive(SSL *c, SSL *s)
{
    int cdone = 0, sdone = 0, r;

    for (int i = 0; i < 8; i++) {
        if (!cdone) {
            r = SSL_do_handshake(c);
            if (r == 1)
                cdone = 1;
            else if (!would_block(c, r))
                return -1;
        }
        if (!sdone) {
            r = SSL_do_handshake(s);
            if (r == 1)
                sdone = 1;
            else if (!would_block(s, r))
                return -1;
        }
        if (cdone && sdone)
            return 0;
    }
    return -1; /* no progress */
}

int oss_handshake(void)
{
    SSL *c = NULL, *s = NULL;

    if (!g_hs_c)
        return -1;
    BIO_up_ref(g_hs_c);
    BIO_up_ref(g_hs_s);
    if (new_pair(g_hs_c, g_hs_s, &c, &s) || drive(c, s))
        goto fail;
    SSL_free(c);
    SSL_free(s);
    if (BIO_ctrl_pending(g_hs_c) | BIO_ctrl_pending(g_hs_s))
        goto stale; /* never expected: leftover bytes would break the next handshake */
    return 0;
fail:
    report("handshake");
    SSL_free(c);
    SSL_free(s);
stale:
    /* An aborted handshake can leave bytes in the pair: start the next one clean. */
    free_hs_pair();
    if (BIO_new_bio_pair(&g_hs_c, 0, &g_hs_s, 0) != 1)
        g_hs_c = g_hs_s = NULL;
    return -1;
}

int oss_records_setup(void)
{
    BIO *bc = NULL, *bs = NULL;

    free_records();
    if (!g_cctx || BIO_new_bio_pair(&bc, RECORDS_PIPE, &bs, 0) != 1) {
        report("records BIO pair");
        return -1;
    }
    if (new_pair(bc, bs, &g_rc, &g_rs) || drive(g_rc, g_rs)
        || SSL_get_verify_result(g_rc) != X509_V_OK) {
        report("records handshake");
        free_records();
        return -1;
    }
    return 0;
}

/* Server reads whatever is in the pipe (used only if the client's write blocks). */
static int drain(uint8_t *out, size_t len, size_t *got)
{
    size_t n;

    while (*got < len) {
        if (!SSL_read_ex(g_rs, out + *got, len - *got, &n))
            return SSL_get_error(g_rs, 0) == SSL_ERROR_WANT_READ ? 0 : -1;
        *got += n;
    }
    return 0;
}

int oss_records(const uint8_t *msg, size_t len, uint8_t *out)
{
    size_t got = 0, n;

    if (!g_rc || len > OSS_RECORDS_MAX)
        return -1;
    if (len == 0)
        return 0;
    /* All len bytes in one SSL_write (OpenSSL cuts 16 KiB records). The pipe holds a
     * whole OSS_RECORDS_MAX, so this succeeds the first time; the retry path (drain
     * the server, repeat the identical write) is only a safety net. */
    while (!SSL_write_ex(g_rc, msg, len, &n)) {
        if (SSL_get_error(g_rc, 0) != SSL_ERROR_WANT_WRITE || drain(out, len, &got))
            goto fail;
    }
    while (got < len) {
        if (!SSL_read_ex(g_rs, out + got, len - got, &n))
            goto fail;
        got += n;
    }
    return 0;
fail:
    report("records");
    return -1;
}

int oss_negotiated(struct oss_info *info)
{
    const SSL_CIPHER *cc, *sc;
    const char *cg, *sg;

    if (!g_rc || g_group < 0)
        return -1;
    cc = SSL_get_current_cipher(g_rc);
    sc = SSL_get_current_cipher(g_rs);
    cg = SSL_get0_group_name(g_rc);
    sg = SSL_get0_group_name(g_rs);
    info->version = SSL_get_version(g_rc);
    info->cipher = cc ? SSL_CIPHER_get_name(cc) : NULL;
    info->group = cg;
    info->group_id = SSL_get_negotiated_group(g_rc);
    info->peername = SSL_get0_peername(g_rc);
    info->middlebox_compat = (SSL_get_options(g_rc) & SSL_OP_ENABLE_MIDDLEBOX_COMPAT) != 0;
    if (SSL_version(g_rc) != TLS1_3_VERSION || SSL_version(g_rs) != TLS1_3_VERSION)
        return -1;
    if (!cc || !sc || SSL_CIPHER_get_protocol_id(cc) != 0x1303
        || SSL_CIPHER_get_protocol_id(sc) != 0x1303)
        return -1;
    if (!cg || !sg || strcasecmp(cg, group_names[g_group]) != 0
        || strcasecmp(sg, group_names[g_group]) != 0
        || SSL_get_negotiated_group(g_rs) != info->group_id)
        return -1;
    if (SSL_get_verify_result(g_rc) != X509_V_OK)
        return -1;
    return 0;
}
