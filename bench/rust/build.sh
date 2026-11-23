#!/usr/bin/env bash
# Builds the rustls side of the clever-tls13 comparison, offline:
#   OUTDIR/librustls_shim.a   staticlib with the C API of rustls_shim.h
#   OUTDIR/rustls_peer        TCP interop peer (server / client)
#
#   bench/rust/build.sh OUTDIR
#
# This is a heavy command: run it under the host lock from the repository root,
#   tools/heavy.sh bench/rust/build.sh OUTDIR
# (it does not take the lock itself, since the lock is not reentrant).
#
# rustls 0.23.46 + aws-lc-rs 1.19.0 (aws-lc-sys 0.47.0) from the local cargo cache;
# release profile: opt-level 3, lto, codegen-units 1, panic=abort (Cargo.toml).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
[[ $# -eq 1 ]] || { echo "usage: $0 OUTDIR" >&2; exit 2; }
mkdir -p "$1"
out=$(cd "$1" && pwd)

export RUSTFLAGS="-C target-cpu=native"
locked=()
[[ -f $here/Cargo.lock ]] && locked=(--locked)
cargo build --manifest-path "$here/Cargo.toml" --offline --release ${locked[@]+"${locked[@]}"} \
  --lib --bin rustls_peer

cp "$here/target/release/librustls_shim.a" "$out/librustls_shim.a"
cp "$here/target/release/rustls_peer" "$out/rustls_peer"
echo "built $out/librustls_shim.a and $out/rustls_peer"
