#!/usr/bin/env bash
# The benchmark (BENCHMARKS.md): builds Clever's drop-in C (dist/, clang -O3 -mcpu=native),
# the OpenSSL 4.1.0 side (bench/c/ossl.c against Homebrew's openssl@4) and the rustls side
# (bench/rust, --release, target-cpu=native) into one binary, and both wasm routes; then runs
#   bench/c/bench.c       15 rounds of ~150 ms per implementation: handshakes, records
#   bench/wasm/bench.mjs  15 rounds: `clever wasm --direct` against the LLVM route
# under the host lock (tools/heavy.sh), each once the 1-minute load average is below 4.
# Raw logs: bench/results/native.txt, bench/results/wasm.txt; tables: bench/report.py.
#   bench/run.sh [ROUNDS] [MS]
set -euo pipefail
cd "$(dirname "$0")/.."
rounds=${1:-15}; ms=${2:-150}
O=${OSSL_PREFIX:-/opt/homebrew/opt/openssl@4}
B=out/benchrun
mkdir -p "$B" bench/results
export CLEVER_TV=strict
tools/dist.sh "$B/dist" > /dev/null
cmp -s "$B/dist/clever_tls13.c" dist/clever_tls13.c || { echo "dist/ is not current: run tools/dist.sh" >&2; exit 1; }
cp dist/clever_tls13.h "$B/tls13.h"
tools/heavy.sh bench/rust/build.sh out/rust > /dev/null
clang -O3 -mcpu=native -w -c dist/clever_tls13.c -o "$B/clever_tls13.o"
clang -O3 -mcpu=native -w -I "$B" -I tests/c -I bench/c -I bench/rust -I "$O/include" bench/c/bench.c bench/c/ossl.c \
  "$B/clever_tls13.o" out/rust/librustls_shim.a -L"$O/lib" -lssl -lcrypto -Wl,-rpath,"$O/lib" -o "$B/bench"
tools/clever.sh wasm src/api.clvr --require-noabort -o "$B/tls13.llvm.wasm" > /dev/null
{
  echo "# $(date -u +%Y-%m-%dT%H:%M:%SZ) $(sysctl -n machdep.cpu.brand_string); $($O/bin/openssl version | head -1); rustls 0.23.46 (aws-lc-rs 1.19.0); clever $(git rev-parse --short HEAD)"
  HEAVY_MAX_LOAD=4 tools/heavy.sh "$B/bench" "$rounds" "$ms" tests/certs all
} | tee bench/results/native.txt
{
  echo "# $(date -u +%Y-%m-%dT%H:%M:%SZ) node $(node --version)"
  HEAVY_MAX_LOAD=4 tools/heavy.sh node bench/wasm/bench.mjs dist/clever_tls13.wasm "$B/tls13.llvm.wasm" tests/certs "$rounds" "$ms"
} | tee bench/results/wasm.txt
