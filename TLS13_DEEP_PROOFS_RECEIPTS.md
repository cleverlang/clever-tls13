# TLS 1.3 deep proof receipts

Branch `feat/deep-tls13-proofs`, based on `0730701`. Verification used the
`cleverlang-super-prover` build at `83aa21ef` with `CLEVER_TV=strict`.

## Counts

| | before (`0730701`) | after |
|---|---|---|
| proven laws | 21 | **136** (+115) |
| laws proven by the Clever kernel (`proof by bv`) | 20 | **135** (+115) |
| laws proven by Lean | 1 | 1 (`rot8_is_rotl`) |
| source files carrying laws | 4 (record, handshake, x509, aead) | 9 (+ conn, kex, hkdf, layout, mlkem) |
| `@noabort(strict)` exports | 15 | 15 (`--require-noabort` for C, wasm `--direct`, wasm LLVM) |
| trap instructions in the emitted C | 0 | 0 |
| input-dependent C trap sites (`clever checks --target c --input`) | — | 0 |
| trap checks reachable from an export (both wasm modules) | 0 | 0 |
| trap sites in the package's own code (`tools/sites.py`, c and wasm) | 0 | 0 |
| `unsafe` / `extern` in `src/` | 0 / 0 | 0 / 0 |
| source mutations rejected by a named law (`tools/prove_mutants.py`) | none | 20 / 20 |

New laws per file: `record.clvr` 23 (8 → 31), `conn.clvr` 7, `handshake.clvr` 39 (8 → 47),
`kex.clvr` 8, `hkdf.clvr` 8, `layout.clvr` 14, `mlkem.clvr` 5, `x509.clvr` 11 (2 → 13);
`aead.clvr` unchanged (3).

## The laws are about the code that runs

No law is about a copy. Where a fact lived inline in a handler, it was moved into a small
pure function that the handler now calls, and the laws are stated on that function:

| helper | used by | what the laws pin down |
|---|---|---|
| `nextPhase(p, t, client, hrr)` | every phase change in `handshake.clvr` (the handlers pass the phase they read) | moves only on accepted messages; strictly forward; connected only via the peer's Finished; Finished after CertificateVerify after Certificate after EncryptedExtensions after a real ServerHello; one HelloRetryRequest per side; roles never cross; no 2-message shortcut to connected |
| `accepts` (existing) | `handleMessage` | 13 more table laws: roles, unknown types and phases (incl. `P_NONE`) accept nothing, each server message in exactly its phase |
| `downgradeSentinel(w)` | ServerHello without supported_versions | true exactly for `DOWNGRD 01` / `DOWNGRD 00`, byte for byte (RFC 8446 §4.1.3) |
| `extSpan(p, end, l)` | `extNext` (every extension walk) | an extension that fits ends in `(p, end]` at exactly `p + 4 + l`; fits exactly when the block holds it |
| `kuAllowed(prev)` | `peerKeyUpdate` | at most `KU_MAX` in a row; the counter never wraps |
| `seqUsable(seq)` | `sealRecord`, `openRecord` | usable exactly for 0 .. 2^64 - 3; never wraps; downward closed |
| `nonceByte` (existing) | `recordNonce` | AEAD nonce uniqueness for any IV (distinct seq ⇒ some nonce byte differs); consecutive records differ in the last byte; padding bytes zero; truncation to U8 exact |
| `sealedLen` (existing) | `sealRecord` | exact, injective, header bytes exact, fits the receiver's input buffer |
| `openPack` / `openLen` / `openType` | `openRecord`, `processRecord` | lossless round trip; injective; never equal to an `OPEN_*` error code |
| `recordLimit(epoch)` | `connFeed` | 2^14 plaintext, 2^14 + 256 protected; every accepted record lies in `st[ST_IN, ST_OUT)`; the `total > IN_MAX` refusal is unreachable |
| `highByte` / `nonZero` (existing) | `innerEnd` (padding strip) | the content-type byte lies in the last non-zero word; nonZero is an exact 0/1 flag |
| `keyShareLen(group, client)`, `sharedLen(group)` | `kexClientFinish`, `kexServer`, `serverFlight` | X25519MLKEM768: 1184 + 32 = 1216 (client), 1088 + 32 = 1120 (server), X25519 32; X25519 is the last 32 bytes; client and server lengths differ; known exactly for groups with a group bit; fits `ST_KS_PUB`; shared secret 32 / 64 in its key-store slot |
| `labelArgsOk`, `labelInfoLen`, `expandArgsOk` | `expandLabel(With)`, `hkdfExpand(With)` | HkdfLabel fits its 514-byte buffer and HKDF-Expand's limit; length bytes (L, label, context) exact; Expand's 547-byte message buffer never truncates; 255 rounds always suffice |
| `diffStep` / `diffStepS` | `bytesEq`, `finishedOk`, `x25519Shared` | symmetric, reflexive, sticky, order-independent, zero exactly on equality (public and secret), all-zero check exact |
| `lower` / `caseDiff` | `dnsMatch` (host-name check) | folds only A–Z, idempotent, never yields upper case, equal only for the same letter in two cases |
| `compress10` / `compress4` (existing) | ML-KEM encryption | equal FIPS 203 Compress_d = round(2^d/q · x) mod 2^d for every x < q; bounded; nibble packing lossless |
| `derLenField`, `derTag/Hdr/Len/End` (existing) | `derAt` and every DER walk | every length < 2^24 has an accepted encoding; long and indefinite forms refused; header word unpacks losslessly; a fitting element ends inside its parent |
| layout constants | the buffers | state, work and key-store regions do not overlap |

`expandArgsOk` and `labelArgsOk` are `inline`: as ordinary calls they hid the range
checks from the `@noabort` prover (5 kept overflow sites in `hkdf.clvr`); inlined, the
package has 0 sites again on both targets.

The unfiltered C checks report contains 102 rows across 57 distinct sites in vendored
generic crypto helpers. The Wasm source-location report also lists 57 vendored sites.
The strict C build emits none of those sites. The gate reads the 15 exact obligation results
from the C build's trust report and runs the source-location trap audit for both targets.

Five private wrappers (`highBytePub`, existing, and the new `nonZeroPub`, `diffStepPub`,
`compress10Pub`, `compress4Pub`) declassify a secret helper's result so a law can state
it. No export calls them; they are listed in `tests/declassify.expect` (27 functions, 59
calls).

The word kernel's `bv` only unfolds compositions of `nextPhase` two deep (three and four
deep are reported as "not a claim over words the solver refutes"), so the no-shortcut
laws are stated over two transitions.

## Negative checks

`python3 -I tools/prove_mutants.py` changes one expression or condition in a disposable
copy of `src/` per case. A named law rejected each of the 20 changes.

```
nonce-byte-order seq-wraps open-pack-shift sealed-no-type-byte record-limit-too-big
verify-skips-cert finished-skips-verify second-hrr ee-as-server downgrade-any-version
ext-span-short ku-one-more hybrid-share-no-x25519 label-too-long diff-and
diff-secret-forgets compress10-shift compress4-rounding lower-off-by-one der-len-not-minimal
```

## Gate (`tests/run.sh --full` steps)

| step | result |
|---|---|
| `clever prove` of every file with laws | 135 Clever-kernel proofs and one Lean proof |
| `--require-noabort` C / wasm `--direct` / wasm LLVM | pass; C 0 `__builtin_trap`; no trap reachable in either wasm |
| `tools/sites.py` (c, wasm) | 0 sites in `src/` |
| secrets | 27 functions declassify, all listed |
| vectors (SHA-2, HMAC, HKDF, RFC 8448 both traces) | 113 checks, 0 failures |
| primitives vs RFC 8439/8032 and OpenSSL libcrypto | 50,900 checks, 0 failures |
| engine against itself, -O2 and ASan/UBSan | 504 + 504 checks, 0 failures |
| interop, OpenSSL 4.1.0 and rustls 0.23.46 | 25 passed, 0 failed |
| fuzz under ASan/UBSan | 3 × 100,000 cases, 0 failures |
| wasm replay (direct, LLVM) | 100,000 / 100,000 as native each |
| `dist/` | regenerated byte for byte with `tools/dist.sh` |
| `tests/unit/clever.lock` | current with the specified Super-Prover build. The TLS refactor exposed 41 new definitions and 38 new laws to the unit package and changed nine HKDF or key-schedule definitions. |
