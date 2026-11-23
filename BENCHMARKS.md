# Benchmarks

clever-tls13 against OpenSSL 4.1.0 and rustls 0.23.46 (with aws-lc-rs 1.19.0), all three in
one process on an Apple M5 Max, and its two WebAssembly routes against each other. 15 rounds
per workload; a ratio is other's time / Clever's time (above 1: Clever faster), and **a win
is more than 5% faster, a loss more than 5% slower**. The raw logs are in `bench/results/`;
`bench/run.sh` reproduces the run and `bench/report.py` makes these tables.

## Summary

- **Handshakes.** One complete TLS 1.3 handshake in memory (client and server, Ed25519
  certificate verified, both Finished checked) takes Clever 101.5 us with X25519 and
  127.0 us with X25519MLKEM768: **2.17 and 2.34 times faster than OpenSSL 4.1.0**, and
  **7% and 6% slower than rustls** (two losses). Where the difference to rustls is: see
  "Where the time goes".
- **Records.** Sealing, moving and opening ChaCha20-Poly1305 records: **wins against both
  at 64 B (1.99 and 1.17 times), at 16 KiB (1.20 and 1.32) and on a 1 MiB stream (1.19 and
  1.25)**; at 1 KiB a tie with both (0.976 and 0.980: 2% behind, inside the margin).
- **In all**, against OpenSSL **5 wins, 1 tie, 0 losses**; against rustls **3 wins, 1 tie,
  2 losses**.
- **WebAssembly.** `clever wasm --direct` is faster than the LLVM route on the 1 MiB
  stream (1.057), ties on records of 64 B to 16 KiB, and is slower on both handshakes
  (0.914 and 0.844).

## Results

### Handshakes (one complete handshake in memory, both sides; microseconds, lower is better)

| group | Clever | OpenSSL 4.1.0 | OpenSSL / Clever | rustls 0.23.46 | rustls / Clever | Clever's client / server |
|---|---:|---:|---|---:|---|---|
| X25519 + Ed25519 | 101.5 | 220.2 | **2.168** (win) | 93.9 | **0.926** (loss) | 62.2 / 37.4 |
| X25519MLKEM768 + Ed25519 | 127.0 | 297.7 | **2.336** (win) | 119.6 | **0.939** (loss) | 78.7 / 46.2 |

### Records (client writes, server reads; ChaCha20-Poly1305; MB/s of application data, higher is better)

| data | Clever | OpenSSL 4.1.0 | OpenSSL / Clever | rustls 0.23.46 | rustls / Clever |
|---|---:|---:|---|---:|---|
| 64 B | 182 | 92 | **1.985** (win) | 156 | **1.170** (win) |
| 1 KiB | 702 | 719 | **0.976** (tie) | 716 | **0.980** (tie) |
| 16 KiB | 1,319 | 1,097 | **1.202** (win) | 994 | **1.324** (win) |
| 1 MiB | 1,297 | 1,093 | **1.188** (win) | 1,043 | **1.245** (win) |

Against openssl: 5 wins, 1 ties, 0 losses.  
Against rustls: 3 wins, 1 ties, 2 losses.  

### WebAssembly: `clever wasm --direct` against the LLVM route (Node)

| workload | --direct | LLVM route | LLVM / --direct |
|---|---:|---:|---|
| handshake X25519 | 340.4 us | 310.7 us | **0.914** (LLVM faster) |
| handshake X25519MLKEM768 | 425.9 us | 359.5 us | **0.844** (LLVM faster) |
| records 64 B | 74.9 MB/s | 78.2 MB/s | **0.951** (tie) |
| records 1024 B | 385.0 MB/s | 389.2 MB/s | **0.991** (tie) |
| records 16384 B | 717.3 MB/s | 683.6 MB/s | **1.050** (tie) |
| records 1048576 B | 739.9 MB/s | 697.1 MB/s | **1.057** (--direct faster) |

--direct against the LLVM route: faster on 1, a tie on 3, slower on 2.

## Method

- **Implementations.** Clever: `dist/clever_tls13.c` (the drop-in file: `clever c` with
  `CLEVER_TV=strict` and `--require-noabort`) compiled with clang `-O3 -mcpu=native`.
  OpenSSL 4.1.0 (Homebrew's `openssl@4`, libssl and libcrypto as shipped: its assembly
  ChaCha20-Poly1305, X25519, Ed25519 and ML-KEM) through `bench/c/ossl.c`, two SSLs over a
  BIO pair. rustls 0.23.46 with the aws-lc-rs 1.19.0 provider (aws-lc 0.47.0, its
  s2n-bignum assembly for the curves), `--release`, `-C target-cpu=native`, LTO, one
  codegen unit, through a C shim (`bench/rust`). All three in one process
  (`bench/c/bench.c`), on the same certificates and data.
- **Configuration, all three.** TLS 1.3 only, TLS_CHACHA20_POLY1305_SHA256 only, one key
  exchange group (X25519 or X25519MLKEM768), an Ed25519 server certificate issued by an
  Ed25519 CA, the client verifying it for "localhost" with that CA as its only trust
  anchor, no resumption and no tickets, no client authentication. OpenSSL and rustls send
  and expect the middlebox-compatibility ChangeCipherSpec as Clever does.
- **Workloads.** `handshake`: a new client and a new server, every flight moved between
  them in memory, until both have finished (the certificate verified, both Finished
  checked); the time per handshake covers both sides, including their randomness
  (Clever's from `arc4random_buf`; OpenSSL's and rustls's from their own generators).
  Clever's server key is made once (`tls13_server_key`), as the others load theirs once
  per configuration. `records N`: on one connected pair, the client writes N bytes
  (records of up to 16 KiB), the bytes move to the server, the server reads all N:
  sealing, the transfer and opening; throughput is application data per second.
- **Measure.** Every result is checked first (the handshake completed; the bytes read are
  the bytes written). Then 15 rounds; in each the implementations take turns (the order
  rotates every round), each running back to back for about 150 ms of thread CPU time,
  the clock read once per batch of about a millisecond. A figure is the median over
  rounds of the mean per call; a ratio is the median over rounds of other's time /
  Clever's time, so **above 1 Clever is faster**: above 1.05 a win, below 0.95 a loss, in
  between a tie.
- **Wasm.** `bench/wasm/bench.mjs`: `dist/clever_tls13.wasm` (`clever wasm --direct`)
  against `clever wasm` (the LLVM route) in Node, the same handshakes and records, both
  modules checked first; 15 rounds of about 150 ms each, alternating.
- **Host.** Apple M5 Max, one thread at user-interactive QoS. `bench/run.sh` builds
  everything, then runs each benchmark under the host lock (`tools/heavy.sh`), started
  once the 1-minute load average was below 4.

## Where the time goes

Profiles with `sample` of the benchmark running one implementation at a time
(`BENCH_ONLY`, `BENCH_GROUP`, `BENCH_SIZE`).

**Records.** At 16 KiB nearly all of Clever's time is the AEAD (seal about half, open
about half); copies are 3%. ChaCha20-Poly1305 alone, measured with a small driver against
OpenSSL's EVP interface on the same machine, seals at 2.7-2.9 GB/s and opens at 2.9 GB/s,
where EVP does 2.2 GB/s both ways. The 1 KiB tie is per-record work: a record is 1,025
bytes (the content-type byte), split into a 192-byte head, one 576-byte chunk, one 256-byte
chunk and a 1-byte tail, each with its own keystream setup.

**Handshakes.** Per X25519MLKEM768 handshake (both sides), from the profile of the final
binary: the two X25519 shared secrets (crypto's Montgomery ladder) 20%, the client's two
Ed25519 verifications (certificate and CertificateVerify) 20%, ML-KEM-768 (key generation,
encapsulation, decapsulation) 16%, the three fixed-base multiplications (both X25519 public
keys and the server's signature) 12%, field inversions and other shared field code 10%,
SHA-256 over secrets (HMAC and HKDF, portable code) 11%, the rest (parsing, transcript
hash, records, the benchmark's clock) 11%. rustls's profile spends about the same on the
shared secrets and the verifications (aws-lc's s2n-bignum assembly), less on its
fixed-base multiplications and ML-KEM (assembly Keccak and NTT), a fraction on SHA-256
(the hardware instructions), and 14% in `getentropy` system calls. What remains of the
difference is the price of two choices here: SHA-256 over keys stays portable, because
crypto's hardware SHA-2 functions take public types and the engine does not declassify
keys to use them; and the comb, the ML-KEM sampling and Keccak over secrets are
constant-time Clever, where aws-lc's are hand-written assembly.

## The hill climb

From the first complete engine to the figures above (each step checked by the gate before
the next; ratios from shorter runs while other work was on the host, so indicative):

| step | X25519 handshake | X25519MLKEM768 handshake | 16 KiB records | 1 KiB records |
|---|---|---|---|---|
| first engine | 163 us (rustls 0.62) | 190 us (rustls 0.67) | 737 MB/s (OpenSSL 0.75) | 470 MB/s (0.80) |
| one-pass AEAD open (2.95 GB/s from 1.32) | | | 1,266 MB/s (1.17) | 643 MB/s (0.94) |
| seal's head and tails: no discarded MAC, short tails from two blocks | | | 1,307 MB/s (1.19) | 0.97 |
| fixed-base comb for Ed25519 signing and X25519 public keys | 118 us (0.85) | 144 us (0.87) | | |
| one HMAC key per secret; the constant salt precomputed | 116 us (0.87) | 141 us (0.89) | | |
| the server's key made once (`tls13_server_key`) | 106.5 us (0.93) | 132.8 us (0.95) | | |

## Reproduce

```sh
bench/run.sh            # builds dist/'s C, OpenSSL's and rustls's sides, both wasm routes; runs both benchmarks under tools/heavy.sh
python3 -I bench/report.py bench/results/native.txt bench/results/wasm.txt
```
