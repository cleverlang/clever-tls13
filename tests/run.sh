#!/usr/bin/env bash
# The gate: everything that must hold before a commit (README.md, "Tests").
#
#   tests/run.sh            the fast tier (a few minutes once proofs are cached)
#   tests/run.sh --full     300,000 fuzz cases under ASan/UBSan, 100,000 replayed in each wasm
#
#  1. obligations: `clever check`; `clever prove` of every module with laws (all proven,
#     cached in out/prove-cache); the C build's @noabort report matches
#     tests/noabort.expect; `--require-noabort` for C, `clever wasm --direct` and the
#     LLVM route; the emitted C holds no trap instruction, and no trap check is reachable
#     from an export in either wasm module (tools/wasm_traps.py); tools/sites.py finds no
#     trap site in the package's own code on either target
#  2. secrets: every `declassify` is one tests/declassify.expect lists
#  3. vectors (tests/c/vectors.c): SHA-2, HMAC (RFC 4231), HKDF (RFC 5869), every key
#     schedule step of RFC 8448's two handshakes, and both handshakes through the engine's
#     own transcript and key schedule code, byte for byte
#  4. primitives (tests/c/crypto.c) against RFC 8439/8032 and OpenSSL's libcrypto
#  5. the engine against itself (tests/c/loop.c), -O2 and ASan/UBSan
#  6. live interop (tests/interop.sh) with OpenSSL 4.1.0 and rustls, both directions
#  7. fuzzing (tests/c/fuzz.c under ASan/UBSan; the same cases in both wasm modules,
#     tests/wasm/fuzz.mjs)
#  8. dist/ is what tools/dist.sh makes of the sources now; tests/unit/clever.lock is current
#
# Needs clang, node, python3, cargo (offline, for rustls), wasm2wat (wabt) and OpenSSL 4.1.0
# (Homebrew openssl@4). Heavy steps take the host lock (tools/heavy.sh). CLEVER_TV=strict.
# Expected outputs never come from the code under test: published vectors, OpenSSL,
# rustls, crypto's ML-KEM, and the run's own peer.
set -euo pipefail
cd "$(dirname "$0")/.."
export CLEVER_TV=strict
C=tools/clever.sh
OUT=out/test
mkdir -p "$OUT"
full=0; [[ ${1:-} == --full ]] && full=1
fail() { echo "FAIL: $*"; exit 1; }
step() { echo "== $*"; }
OSSL_PREFIX=${OSSL_PREFIX:-/opt/homebrew/opt/openssl@4}
OPENSSL=${OPENSSL:-/opt/homebrew/bin/openssl}
[[ -f $OSSL_PREFIX/include/openssl/ssl.h ]] || fail "OpenSSL 4 headers not found (brew install openssl@4)"
$OPENSSL version | grep -q '^OpenSSL 4\.1\.0' || fail "OpenSSL 4.1.0 is needed at $OPENSSL"

step "obligations"
$C check src/api.clvr > /dev/null
for f in $(grep -l '^law' src/*.clvr); do
  tools/heavy.sh tools/prove.sh "$f" "$OUT/$(basename "$f" .clvr).proofs.json" > "$OUT/prove.log" 2>&1 \
    || { cat "$OUT/prove.log"; fail "clever prove $f"; }
  if grep -Eq '^(FAILED|failed|unproven)' "$OUT/prove.log"; then cat "$OUT/prove.log"; fail "a law of $f is not proven"; fi
  echo "   $f: $(grep -c '^proven' "$OUT/prove.log") laws proven"
done
$C c src/api.clvr --require-noabort --trust-report "$OUT/tls13.trust.json" --no-env -o "$OUT/tls13.c" > "$OUT/noabort.log" 2>&1 || { cat "$OUT/noabort.log"; fail "--require-noabort (C)"; }
python3 -I -c '
import json, sys
for row in json.load(sys.stdin)["rows"]:
    if row["section"] == "proven" and row["label"] == "noabort":
        for item in row["items"]:
            print(f"noabort {item}")
' < "$OUT/tls13.trust.json" | diff -u tests/noabort.expect - || fail "the @noabort obligations differ from tests/noabort.expect"
$C header src/api.clvr -o "$OUT/tls13.h"
$C wasm src/api.clvr --direct --require-noabort -o "$OUT/tls13.direct.wasm" > "$OUT/noabort.log" 2>&1 || { cat "$OUT/noabort.log"; fail "--require-noabort (wasm --direct)"; }
$C wasm src/api.clvr --require-noabort -o "$OUT/tls13.llvm.wasm" > "$OUT/noabort.log" 2>&1 || { cat "$OUT/noabort.log"; fail "--require-noabort (wasm, LLVM)"; }
traps=$(grep -v '^ \*' "$OUT/tls13.c" | grep -c '__builtin_trap' || true)
[[ $traps == 0 ]] || fail "the emitted C holds $traps trap instruction(s)"
for m in direct llvm; do
  python3 -I tools/wasm_traps.py "$OUT/tls13.$m.wasm" > "$OUT/traps.$m.log" || { cat "$OUT/traps.$m.log"; fail "a trap check is reachable in the $m wasm"; }
done
for target in c wasm; do
  python3 -I tools/sites.py src/api.clvr --target "$target" > "$OUT/sites.$target.log" || fail "clever checks ($target)"
  if grep '^src/' "$OUT/sites.$target.log"; then fail "trap sites in the package ($target)"; fi
done
echo "   $(wc -l < tests/noabort.expect | tr -d " ") exports @noabort(strict); no trap instruction in the C, none reachable in either wasm"

step "secrets"
python3 -I tools/declassify.py src | diff -u tests/declassify.expect - || fail "the declassifications differ from tests/declassify.expect"
$C secrets src/api.clvr > "$OUT/secrets.log" 2>&1 || { cat "$OUT/secrets.log"; fail "clever secrets"; }
echo "   $(wc -l < tests/declassify.expect | tr -d ' ') functions declassify, each listed and reviewed"

step "vectors: SHA-2, HMAC, HKDF, RFC 8448 (the key schedule, and the engine's)"
$C c tests/unit/unit.clvr --require-noabort -o "$OUT/unit.c" > "$OUT/unit.log" 2>&1 || { cat "$OUT/unit.log"; fail "the unit package"; }
$C header tests/unit/unit.clvr -o "$OUT/unit.h"
clang -O2 -w -I "$OUT" tests/c/vectors.c "$OUT/unit.c" -o "$OUT/vectors"
"$OUT/vectors" tests/vectors/rfc8448-simple.txt tests/vectors/rfc8448-hrr.txt | tail -1

step "primitives against RFC 8439/8032 and OpenSSL's libcrypto"
clang -O2 -w -I "$OUT" -I "$OSSL_PREFIX/include" tests/c/crypto.c "$OUT/unit.c" -L"$OSSL_PREFIX/lib" -lcrypto \
  -Wl,-rpath,"$OSSL_PREFIX/lib" -o "$OUT/crypto"
"$OUT/crypto" -n $((full ? 4 : 1))

step "the engine against itself, -O2 and ASan/UBSan"
clang -O2 -w -I "$OUT" -I tests/c tests/c/loop.c "$OUT/tls13.c" -o "$OUT/loop"
"$OUT/loop" tests/certs
clang -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -w -I "$OUT" -I tests/c tests/c/loop.c "$OUT/tls13.c" -o "$OUT/loop-asan"
"$OUT/loop-asan" tests/certs

step "interop: OpenSSL 4.1.0 and rustls"
tools/heavy.sh bench/rust/build.sh out/rust > /dev/null
clang -O2 -w -I "$OUT" -I tests/c tools/tls_cli.c "$OUT/tls13.c" -o "$OUT/tls_cli"
OPENSSL=$OPENSSL tests/interop.sh "$OUT/tls_cli" out/rust/rustls_peer > "$OUT/interop.log" 2>&1 || { grep -E '^(FAIL|==)' "$OUT/interop.log"; fail "interop"; }
tail -1 "$OUT/interop.log"

step "fuzzing under ASan/UBSan, then the same cases in both wasm modules"
clang -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -w -I "$OUT" -I tests/c tests/c/fuzz.c "$OUT/tls13.c" -o "$OUT/fuzz-asan"
clang -O2 -w -I "$OUT" -I tests/c tests/c/fuzz.c "$OUT/tls13.c" -o "$OUT/fuzz"
if [[ $full == 1 ]]; then seeds=(101 102 103); n=100000; wn=100000; else seeds=(101); n=30000; wn=3000; fi
for s in "${seeds[@]}"; do tools/heavy.sh "$OUT/fuzz-asan" -n $n -s $s tests/certs | tail -1; done
"$OUT/fuzz" -d $wn -s 201 tests/certs "$OUT/wcases.bin" | tail -1
tools/heavy.sh node tests/wasm/fuzz.mjs tests/certs "$OUT/wcases.bin" "$OUT/tls13.direct.wasm" "$OUT/tls13.llvm.wasm"

step "dist/ and clever.lock are current"
tools/dist.sh "$OUT/dist" > /dev/null
for f in clever_tls13.c clever_tls13.h clever_tls13.wasm; do
  cmp -s "$OUT/dist/$f" "dist/$f" || fail "dist/$f differs from what the sources and this compiler give: run tools/dist.sh"
done
if ! $C lock tests/unit > "$OUT/lock.log" 2>&1; then
  grep -qv '^toolchain:' "$OUT/lock.log" && { cat "$OUT/lock.log"; fail "clever.lock differs: review, then clever lock tests/unit --accept"; }
  echo "   note: the compiler differs from the one clever.lock was accepted with"
fi
echo "   dist/ regenerates byte for byte; tests/unit/clever.lock is current"
echo "== all passed"
