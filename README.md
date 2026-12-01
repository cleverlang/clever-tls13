# clever-tls13

A TLS 1.3 client and server (RFC 8446) in [Clever](../cleverlang), post-quantum ready
(X25519MLKEM768 and X25519), as a sans-I/O engine compiled to one C file with a plain C ABI
(`clever c`) and to WebAssembly (`clever wasm --direct`, Clever's verified emitter, or
through LLVM).

- **Total.** All 15 exports are `@noabort(strict)`: on every build the compiler proves
  that no input, buffer contents or call sequence makes them trap (bounds, overflow,
  shift, division, unwrap), allocate, recurse or call the host. The emitted C contains no
  trap instruction at all, and in both wasm modules no trap check is reachable from an
  export (`tools/wasm_traps.py`). No `unsafe`.
- **Secrets typed as secrets.** Every key, private key, seed, shared secret, traffic
  secret, IV, HMAC state, ML-KEM secret and Finished MAC is `Secret<..>`, which the
  compiler keeps out of branches, indexes and divisions. A value becomes public only
  through `declassify`, in 27 reviewed functions (59 calls; `tests/declassify.expect`,
  checked on every gate run): ciphertexts and tags, public keys, the randoms sent in the clear, the
  record nonce at the AEAD call, the verdicts of the tag, Finished and all-zero X25519
  checks, and a record's content length once its padding is scanned. Five of them
  (`highBytePub`, `nonZeroPub`, `diffStepPub`, `compress10Pub`, `compress4Pub`) exist only
  so laws can state facts about secret-typed helpers; no export calls them. The inner
  plaintext's content type and padding are found by a scan that reads every byte and
  branches on none, and Finished MACs are compared without a branch.
- **Proven laws.** 135 laws checked by the Clever kernel (`proof by bv`) and one checked
  by Lean, stated on the functions the engine runs. The proof receipts describe the
  coverage, and `tools/prove_mutants.py` checks that the laws reject changes to those
  functions.
  - *AEAD nonces*: for any IV, distinct sequence numbers give distinct nonces; consecutive
    records differ in the last byte; the sequence number is usable exactly up to 2^64 - 3
    and never wraps.
  - *Record framing*: sealed lengths are exact, injective, fit the 16-bit field and the
    receiver's buffer; the accepted payload limit is 2^14 plaintext / 2^14 + 256
    protected, and every accepted record stays inside its buffer region; the opened
    (length, type) word round-trips and never collides with an error code; the padding
    scan ends inside the last non-zero word.
  - *Handshake state machine*: one successor function (`nextPhase`) moves every phase; it
    moves only on accepted messages, strictly forward, never across roles, at most one
    HelloRetryRequest per side; connected is reached only through the peer's Finished,
    Finished only after CertificateVerify, CertificateVerify only after Certificate; the
    message table never mixes roles. The downgrade sentinel is recognised exactly
    ("DOWNGRD" 01 / 00), extension walks stay in range and advance, KeyUpdates are bounded.
  - *Key exchange and key schedule*: X25519MLKEM768 shares are exactly 1216 (client) and
    1120 (server) bytes with X25519 the last 32, X25519 32; HkdfLabel's length bytes are
    exact and it always fits HKDF-Expand's buffers.
  - *Constant-time comparison*: the branch-free diff step is symmetric, reflexive, sticky,
    order-independent and zero exactly on equality (public and secret variants); ASCII
    case folding for host names folds only letters.
  - *Also*: ML-KEM Compress_10 / Compress_4 equal FIPS 203's rounding for every coefficient;
    DER lengths are minimal, complete and decode in range; the state, work and key-store
    regions do not overlap; the AEAD's Poly1305 reduction and rotation steps.
- **Byte-exact where there are vectors.** Both RFC 8448 traces (the simple handshake and
  the HelloRetryRequest one) go through the engine's own transcript and key schedule code
  and give every secret, both Finished MACs and the IVs byte for byte; SHA-2, HMAC
  (RFC 4231), HKDF (RFC 5869), ChaCha20-Poly1305 (RFC 8439), Ed25519 (RFC 8032), X25519
  (RFC 7748) against their published vectors, and against OpenSSL's libcrypto on random
  inputs.
- **Interoperable.** Live TCP against OpenSSL 4.1.0 (`s_server`, `s_client`) and rustls
  0.23.46, both directions, both groups, application data and KeyUpdate both ways,
  HelloRetryRequest both ways, Ed25519 and ECDSA P-256 server certificates.
- **Fuzzed.** 300,000 mutated handshakes and record streams under ASan/UBSan (both roles,
  both groups, HRR, an ECDSA chain) per full gate, with an authentication check on every
  case (a completed handshake saw exactly the real handshake records; every byte read is
  one the peer sent), and 100,000 more replayed in both wasm modules with native's
  outcome, byte for byte. No failure, no trap.
- **Speed.** Against OpenSSL 4.1.0 and rustls 0.23.46 (aws-lc-rs) in one process on an M5
  Max: see [Benchmarks](#benchmarks) and BENCHMARKS.md.

## What it speaks

| | |
|---|---|
| version | TLS 1.3 only (`supported_versions`); a TLS 1.2 or older ServerHello is refused (`protocol_version`, or `illegal_parameter` when its random carries the downgrade sentinel) |
| cipher suite | TLS_CHACHA20_POLY1305_SHA256 only |
| key exchange | X25519MLKEM768 (0x11ec: ML-KEM-768 then X25519, 64-byte shared secret) and X25519 (0x001d); the client may share both at once (one X25519 key for both, as draft-ietf-tls-ecdhe-mlkem allows) or one and be asked for the other (HelloRetryRequest); an all-zero X25519 result and an encapsulation key failing FIPS 203's modulus check are refused |
| server signature | Ed25519 (0x0807) |
| server certificates the client accepts | Ed25519 or ECDSA P-256 (CertificateVerify 0x0807 or 0x0403), issued by the one configured trust anchor (Ed25519 or ECDSA P-256 with SHA-256) or that anchor itself (pinned); checked: issuer, signature, validity period (when the caller gives the time), subjectAltName host name (exact or a leftmost-label wildcard), keyUsage and extKeyUsage, unknown critical extensions. Intermediate certificates are not followed. |
| messages | ClientHello, ServerHello, HelloRetryRequest (cookie echoed), EncryptedExtensions, CertificateRequest (answered with an empty Certificate), Certificate, CertificateVerify, Finished, KeyUpdate (both ways, with or without a request; 32 in a row without data at most), NewSessionTicket (ignored), alerts, close_notify |
| middlebox compatibility | a 32-byte legacy_session_id; one ChangeCipherSpec sent; the peer's (the single byte 1, unprotected, during the handshake) dropped |
| not supported | PSK, resumption, 0-RTT (a server skips the early data it cannot read), client certificates, ALPN, AES-GCM, other signature schemes, certificate chains, revocation |

Strictness: lengths must add up exactly, an extension may appear once, nothing that was not
offered may come back (`unsupported_extension`), a handshake message may not span a key
change or be interleaved with another record type, record sizes are bounded (2^14 of
plaintext, 2^14 + 256 of ciphertext), and every failure sends its RFC 8446 alert.

## Use from C

Copy `dist/clever_tls13.c` and `dist/clever_tls13.h`: one translation unit, no
dependencies. A connection is three caller-owned buffers: state and work (public) and the
key store (secret); `tests/c/conn.h` wraps them.

```c
#include "clever_tls13.h"

uint8_t *st = malloc(tls13_state_size()), *wk = malloc(tls13_work_size()), *ks = malloc(tls13_keys_size());
uint8_t entropy[160];   /* tls13_entropy_size(): fresh from a CSPRNG for every connection */
arc4random_buf(entropy, sizeof entropy);
uint64_t r = tls13_client_new(st, tls13_state_size(), wk, tls13_work_size(), ks, entropy, sizeof entropy,
                              (const uint8_t *)"example.com", 11, ca_der, ca_len,
                              3 /* groups: X25519 | X25519MLKEM768 */, 3 /* shares */, time(NULL));
/* loop: send what tls13_output gives, give what arrives to tls13_feed, read the
 * application data with tls13_read, write with tls13_write; tls13_status says where the
 * connection is (handshake done, closed, failed with which alert, the group) */
```

| function | what |
|---|---|
| `tls13_state_size()`, `tls13_work_size()`, `tls13_keys_size()`, `tls13_entropy_size()` | the buffers' sizes (120.5 KiB, 37 KiB, 3 KiB; 160 bytes) |
| `tls13_client_new(st, wk, ks, entropy, server_name, anchor, groups, shares, now)` | a client: the ClientHello is in the output |
| `tls13_server_key(key64, seed)` | the server's key (seed and public key, libsodium's layout), made once per key |
| `tls13_server_new(st, wk, ks, entropy, cert, key64, groups)` | a server for an Ed25519 certificate holding that key |
| `tls13_feed(st, wk, ks, in)` | bytes from the peer: the bytes taken (fewer when data waits to be read or output to be sent) |
| `tls13_output(st, wk, out)`, `tls13_pending(st, wk)` | bytes for the peer |
| `tls13_read(st, wk, out)`, `tls13_write(st, wk, ks, data)` | application data |
| `tls13_key_update(st, wk, ks, request)`, `tls13_close(st, wk, ks)` | KeyUpdate, close_notify |
| `tls13_status(st, wk)` | handshake done, closed, failed, the alert, HelloRetryRequest, the group, the server's signature scheme |

Results at or above 2^64 - 256 are errors (`TLS13_ERR_ARG`, `_STATE`, `_CERT`). `tools/tls_cli.c`
is a complete TCP client and server on these calls.

## Use from WebAssembly

`dist/clever_tls13.wasm` (`clever wasm --direct`) exports the same functions and its
memory; a `&Bytes` is an (i32 pointer, i64 length) pair above `__heap_base`.
`bench/wasm/bench.mjs` and `tests/wasm/fuzz.mjs` drive it.

## Layout

| path | what |
|---|---|
| `src/api.clvr` | the exports |
| `src/conn.clvr` | records in and out, reassembly, alerts, application data |
| `src/handshake.clvr` | both state machines, the messages, the phase/message table and its laws |
| `src/record.clvr` | the record layer: nonces, seal and open, the padding scan, KeyUpdate |
| `src/keysched.clvr`, `src/hkdf.clvr`, `src/sha2.clvr` | the key schedule and transcript; HMAC and HKDF over `Secret<..>`; SHA-256/512 over secrets |
| `src/kex.clvr`, `src/mlkem.clvr`, `src/edbase.clvr` | key exchange; ML-KEM-768 with every secret typed; the fixed-base comb (Ed25519 signing, X25519 public keys) |
| `src/x509.clvr` | DER and the certificate checks |
| `src/sign.clvr`, `src/ed25519.clvr`, `src/p256.clvr`, `src/hash.clvr`, `src/aead.clvr` | Ed25519 signing and verification, ECDSA P-256 verification, public SHA-2, ChaCha20-Poly1305 |
| `src/layout.clvr` | the buffers' layout |
| `vendor/store/` | cleverlang's `lib/crypto` at 96856c7e, pinned by hash (`src/clever.toml`) |
| `tests/` | the gate (`tests/run.sh`), the C tests, the fuzzers, interop, vectors, certificates |
| `bench/` | the in-process benchmark (C, the OpenSSL and rustls shims), the wasm benchmark, `run.sh`, `report.py`, `results/` |
| `tools/` | `clever.sh`, `heavy.sh` (the host lock), `prove.sh`, `sites.py`, `wasm_traps.py`, `declassify.py`, `dist.sh`, `edbase.py`, `tls_cli.c` |
| `dist/` | the drop-in files (regenerated by `tools/dist.sh`, checked by the gate) |

### What comes from lib/crypto, and what does not

The vendored `crypto` package provides X25519, the ML-KEM arithmetic (NTT, sampling,
encodings), SHA-3 and Keccak, the P-256 curve and fields, the secret Ed25519 field and
point arithmetic, and the hardware SHA-2 compression functions. Several of its exports
keep trap sites the `@noabort` prover cannot discharge (ChaCha20-Poly1305, the SHA-2
streaming updates, Ed25519 and P-256 verification, ML-KEM's matrix sampling) or
declassify secrets inside (ML-KEM takes `d` and `m` as public arrays and declassifies the
decrypted message and `z`). So this package carries adapted copies (`aead.clvr`,
`ed25519.clvr`: the same algorithms with explicit range checks, the AEAD then made
one-pass for opening) and its own code on crypto's clean pieces (`hash.clvr`, `p256.clvr`,
`mlkem.clvr`, `edbase.clvr`). `tools/sites.py` still lists sites in crypto's generic or inline
helpers when it checks them alone: none of those bodies is emitted in the C, and in the
direct wasm, which keeps every function, none of them is called.

### Costs of the guarantees

- SHA-256 over secrets (HMAC, HKDF) is portable code: crypto's hardware SHA-2 functions
  take public types, and the engine does not declassify keys to use them. About 60
  compressions per side per handshake.
- A connection is 160.5 KiB of buffers (records in, records out, handshake reassembly).
- The generated C file is 8.5 MB (it compiles in about 6 seconds at -O3).

## Build

```sh
tools/clever.sh c src/api.clvr --require-noabort -o clever_tls13.c     # C
tools/clever.sh header src/api.clvr -o clever_tls13.h
tools/clever.sh wasm src/api.clvr --direct --require-noabort -o clever_tls13.wasm
tools/dist.sh                                                         # dist/: all three
```

Everything is built with `CLEVER_TV=strict` (translation validation of every optimized
function; a rejection is an error). `tools/clever.sh` runs `$CLEVER_BIN`, else `clever` on
`PATH`, else `../cleverlang/.lake/build/bin/clever`.

## Tests

`tests/run.sh` (`--full`: 300,000 fuzz cases, 100,000 in each wasm module) needs clang,
node, python3, cargo (offline), wabt, and OpenSSL 4.1.0 (Homebrew `openssl@4`):

1. **Obligations.** Every law proven; the exports' `@noabort` obligations exactly
   `tests/noabort.expect`; `--require-noabort` for C and both wasm routes; no trap
   instruction in the C, none reachable in either wasm module; no trap site in the
   package's own code.
2. **Secrets.** Every `declassify` is one `tests/declassify.expect` lists.
3. **Vectors.** SHA-2, RFC 4231, RFC 5869, every step of both RFC 8448 traces, and both
   traces through the engine's own key schedule.
4. **Primitives** against RFC 8439/8032/7748 and OpenSSL's libcrypto: the AEAD at every
   length to 1,100 bytes and at record sizes (flipped bits refused, output cleared),
   Ed25519 signatures byte-identical to OpenSSL's, P-256 verification of OpenSSL's
   signatures, ML-KEM identical to crypto's (keys, ciphertexts, shared secrets, implicit
   rejection), the comb against crypto's X25519 ladder.
5. **The engine against itself** (`tests/c/loop.c`, -O2 and ASan/UBSan): every group
   configuration, HelloRetryRequest both ways, three trust configurations, data up to
   256 KiB both ways, KeyUpdate, close_notify, the refusals (unknown CA, wrong name,
   expired, no common group), API misuse.
6. **Interop** (`tests/interop.sh`): 25 live TCP checks with OpenSSL 4.1.0 and rustls.
7. **Fuzzing** (`tests/c/fuzz.c`, `tests/wasm/fuzz.mjs`).
8. **dist/** regenerates byte for byte; `tests/unit/clever.lock` is current.

## Responsible disclosure

If interop or fuzzing finds a peer (OpenSSL, rustls, or any other implementation)
misbehaving, the input is not committed: it is kept outside the repository (a private
directory, mode 700) and reported to the project concerned first. This work found no
such case.

## Benchmarks

Against OpenSSL 4.1.0 (Homebrew) and rustls 0.23.46 with aws-lc-rs 1.19.0 (`--release`,
`target-cpu=native`), all in one process on an M5 Max, Clever's C at `-O3 -mcpu=native`
(BENCHMARKS.md has the method, every row and the raw logs; 15 rounds; a win is more than
5% faster, a loss more than 5% slower):

| | Clever | OpenSSL 4.1.0 | rustls 0.23.46 |
|---|---:|---:|---:|
| handshake, X25519 + Ed25519 | 101.5 us | 220.2 us (Clever 2.17x faster) | 93.9 us (Clever 7% slower) |
| handshake, X25519MLKEM768 + Ed25519 | 127.0 us | 297.7 us (2.34x) | 119.6 us (6% slower) |
| records, 64 B | 182 MB/s | 92 (1.99x) | 156 (1.17x) |
| records, 1 KiB | 702 MB/s | 719 (tie, 2% behind) | 716 (tie, 2% behind) |
| records, 16 KiB | 1,319 MB/s | 1,097 (1.20x) | 994 (1.32x) |
| records, 1 MiB stream | 1,297 MB/s | 1,093 (1.19x) | 1,043 (1.25x) |

- Against OpenSSL **5 wins, 1 tie, 0 losses**; against rustls **3 wins, 1 tie, 2 losses**
  (both handshakes). The handshake gap to rustls is mostly SHA-256 over secrets, kept
  portable instead of declassifying keys for the hardware instructions, and constant-time
  Clever where aws-lc has assembly (BENCHMARKS.md, "Where the time goes").
- **WebAssembly**: `clever wasm --direct` against the LLVM route: faster on the 1 MiB
  stream (1.057), ties on records of 64 B to 16 KiB, slower on both handshakes (0.914 and
  0.844).

`bench/run.sh` reproduces the run under the host lock; `bench/report.py` makes the tables.
