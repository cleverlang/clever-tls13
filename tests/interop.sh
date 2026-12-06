#!/usr/bin/env bash
# Live TCP interop of the engine (tools/tls_cli) with OpenSSL 4.1.0 (s_server, s_client)
# and rustls (bench/rust's rustls_peer), both directions, both groups, application data
# and KeyUpdate both ways, HelloRetryRequest both ways, the three kinds of server
# certificate the client verifies (Ed25519 by an Ed25519 CA, P-256 by an Ed25519 CA,
# Ed25519 by a P-256 CA), and two refusals.
#
#   tests/interop.sh TLS_CLI RUSTLS_PEER [TLS_CLI_NOHW]
#
# TLS_CLI_NOHW, a build with -DCLEVER_NO_HW (AES-GCM on its reference body), adds the server's
# suite choice without AES instructions: ChaCha20-Poly1305 whenever offered.
#
# Each check prints PASS or FAIL with the peer's view (OpenSSL's -msg trace confirms the
# KeyUpdates); exit 0 when every check passes.
set -uo pipefail
CLI=$1
PEER=$2
CLI_NOHW=${3:-}
here=$(cd "$(dirname "$0")/.." && pwd)
C=$here/tests/certs
OSSL=${OPENSSL:-/opt/homebrew/bin/openssl}
T=$(mktemp -d "${TMPDIR:-/tmp}/clever-tls13-interop.XXXXXX")
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; rm -rf "$T"; }
trap cleanup EXIT
free_port() { python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
wait_listen() { for _ in $(seq 200); do lsof -nP -iTCP:$1 -sTCP:LISTEN >/dev/null 2>&1 && return 0; sleep 0.05; done; echo "port $1 never listened"; return 1; }
pass=0; fail=0
verdict() { # name ok
  if [[ $2 -eq 1 ]]; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; fail=$((fail+1)); fi
}
show() { sed "s/^/    $1: /" "$2"; }
osgroup() { case $1 in 1) echo X25519;; 2) echo X25519MLKEM768;; 3) echo X25519MLKEM768:X25519;; esac; }

# ---- our client -> openssl s_server -rev ----
c_os() { # name s_server-groups cert key anchor client-args...
  local name=$1 og=$2 cert=$3 key=$4 anchor=$5; shift 5
  local P; P=$(free_port)
  $OSSL s_server -accept $P -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -groups $og \
    -cert $C/$cert -key $C/$key -rev -naccept 1 -msg >$T/os.out 2>$T/os.err & local sp=$!; pids+=($sp)
  wait_listen $P
  $CLI client --port $P --anchor $C/$anchor --name localhost --message "hello from clever-tls13" --rev "$@" \
    2>$T/c.err; local crc=$?
  wait $sp; local src=$?
  echo "== $name"; show client $T/c.err; grep -E 'KeyUpdate|HelloRetryRequest|ServerHello' $T/os.out | sed 's/^/    s_server -msg: /'
  local ok=0
  [[ $crc -eq 0 && $src -eq 0 ]] && ok=1
  if [[ " $* " == *" --key-update "* ]]; then
    grep -q '^<<< .*KeyUpdate' $T/os.out && grep -q '^>>> .*KeyUpdate' $T/os.out || { echo "    KeyUpdate not seen both ways"; ok=0; }
  fi
  verdict "$name" $ok
}
c_os "clever client -> openssl s_server, X25519MLKEM768, Ed25519 cert" X25519MLKEM768 ed25519.pem ed25519.key.pem ca.der
c_os "clever client -> openssl s_server, X25519, Ed25519 cert" X25519 ed25519.pem ed25519.key.pem ca.der
c_os "clever client -> openssl s_server, X25519MLKEM768, KeyUpdate" X25519MLKEM768 ed25519.pem ed25519.key.pem ca.der --key-update
c_os "clever client -> openssl s_server, X25519, KeyUpdate" X25519 ed25519.pem ed25519.key.pem ca.der --key-update
c_os "clever client -> openssl s_server, X25519MLKEM768, P-256 cert (ecdsa_secp256r1_sha256)" X25519MLKEM768 p256.pem p256.key.pem ca.der
c_os "clever client -> openssl s_server, X25519, P-256 cert, KeyUpdate" X25519 p256.pem p256.key.pem ca.der --key-update
c_os "clever client -> openssl s_server, Ed25519 cert by a P-256 CA" X25519MLKEM768 ed25519-by-p256.pem ed25519.key.pem ca-p256.der
c_os "clever client (X25519 share) -> openssl s_server X25519MLKEM768: HelloRetryRequest" X25519MLKEM768 ed25519.pem ed25519.key.pem ca.der --groups 3 --shares 1
c_os "clever client (X25519MLKEM768 share) -> openssl s_server X25519: HelloRetryRequest" X25519 ed25519.pem ed25519.key.pem ca.der --groups 3 --shares 2 --key-update

# refusals: the wrong trust anchor, the wrong name
refuse_os() { # name anchor name alert-text
  local name=$1 anchor=$2 host=$3 want=$4
  local P; P=$(free_port)
  $OSSL s_server -accept $P -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -cert $C/ed25519.pem \
    -key $C/ed25519.key.pem -rev -naccept 1 >$T/os.out 2>$T/os.err & local sp=$!; pids+=($sp)
  wait_listen $P
  $CLI client --port $P --anchor $C/$anchor --name $host --message hi 2>$T/c.err; local crc=$?
  wait $sp
  echo "== $name"; show client $T/c.err; grep -i alert $T/os.out $T/os.err | head -2 | sed 's/^/    s_server: /'
  local ok=0
  [[ $crc -ne 0 ]] && grep -q "alert $want" $T/c.err && grep -qi "alert" $T/os.out $T/os.err && ok=1
  verdict "$name" $ok
}
refuse_os "clever client refuses an unknown CA (unknown_ca)" ca-p256.der localhost 48
refuse_os "clever client refuses a wrong name (bad_certificate)" ca.der example.com 42

# ---- openssl s_client -> our server ----
# OS_CS: the suites s_client offers, in its order (default AES-128-GCM, then ChaCha20-Poly1305);
# OS_WANT: the suite the server must pick (default TLS_AES_128_GCM_SHA256)
os_c() { # name server-groups s_client-groups stdin-command want [server args] -- [s_client args]
  local name=$1 sg=$2 og=$3 input=$4 want=$5; shift 5
  local sargs=() cargs=()
  while [[ $# -gt 0 && $1 != -- ]]; do sargs+=("$1"); shift; done
  [[ ${1:-} == -- ]] && shift
  cargs=("$@")
  local P; P=$(free_port)
  ${SRV_CLI:-$CLI} server --port $P --cert $C/ed25519.der --seed $C/ed25519.seed --groups $sg ${sargs[@]+"${sargs[@]}"} 2>$T/s.err & local sp=$!; pids+=($sp)
  wait_listen $P
  ( eval "$input"; sleep 1 ) | $OSSL s_client -connect 127.0.0.1:$P -tls1_3 -groups $og \
    -ciphersuites "${OS_CS:-TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256}" -CAfile $C/ca.pem -servername localhost \
    -verify_return_error -verify_hostname localhost -msg ${cargs[@]+"${cargs[@]}"} >$T/o.out 2>$T/o.err; local crc=$?
  wait $sp; local src=$?
  echo "== $name"; show server $T/s.err; grep -E 'Verif|Protocol|Cipher|Negotiated|Peer' $T/o.out $T/o.err | sort -u | head -6 | sed 's/^/    s_client: /'
  grep -E 'KeyUpdate|HelloRetryRequest' $T/o.out | sed 's/^/    s_client -msg: /'
  local ok=0
  [[ $src -eq 0 ]] && grep -qx "$want" $T/o.out && ok=1
  grep -q "Cipher is ${OS_WANT:-TLS_AES_128_GCM_SHA256}" $T/o.out || { echo "    the server did not pick ${OS_WANT:-TLS_AES_128_GCM_SHA256}"; ok=0; }
  if [[ " ${sargs[*]-} ${cargs[*]-} " == *"key"* ]]; then
    grep -q '^<<< .*KeyUpdate' $T/o.out && grep -q '^>>> .*KeyUpdate' $T/o.out || { echo "    KeyUpdate not seen both ways"; ok=0; }
  fi
  verdict "$name" $ok
}
os_c "openssl s_client -> clever server, X25519MLKEM768" 3 X25519MLKEM768 "printf 'hello from openssl\\n'" 'hello from openssl'
os_c "openssl s_client -> clever server, X25519" 3 X25519 "printf 'hello from openssl\\n'" 'hello from openssl'
os_c "openssl s_client {keyup:req} -> clever server, X25519MLKEM768" 3 X25519MLKEM768 "printf 'first\\n{keyup:req}\\nafter key update\\n'" 'after key update' -- -adv
# (OpenSSL answers a KeyUpdate asking for its own with its next write: the second line goes
# after the server's KeyUpdate has arrived)
os_c "openssl s_client -> clever server --key-update (server's KeyUpdate), X25519MLKEM768" 3 X25519MLKEM768 "printf 'first\\n'; sleep 0.5; printf 'second\\n'" 'second' --key-update
os_c "openssl s_client (X25519 share) -> clever server X25519MLKEM768 only: HelloRetryRequest" 2 X25519:X25519MLKEM768 "printf 'after retry\\n'" 'after retry'
# the server's suite choice: AES-128-GCM above; ChaCha20-Poly1305 when it is all the client
# offers, or when the client lists it first (a client without AES instructions)
OS_CS=TLS_CHACHA20_POLY1305_SHA256 OS_WANT=TLS_CHACHA20_POLY1305_SHA256 \
  os_c "openssl s_client (ChaCha20-Poly1305 only) -> clever server" 3 X25519MLKEM768 "printf 'chacha\\n'" 'chacha' -- -adv
OS_CS=TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256 OS_WANT=TLS_CHACHA20_POLY1305_SHA256 \
  os_c "openssl s_client (ChaCha20-Poly1305 first) -> clever server" 3 X25519MLKEM768 "printf 'chacha first\\n'" 'chacha first'
OS_CS=TLS_CHACHA20_POLY1305_SHA256 OS_WANT=TLS_CHACHA20_POLY1305_SHA256 \
  os_c "openssl s_client (ChaCha20-Poly1305 only, X25519 share) -> clever server: HelloRetryRequest" 2 X25519:X25519MLKEM768 "printf 'retry chacha\\n'" 'retry chacha'
# without AES instructions (-DCLEVER_NO_HW) the server takes ChaCha20-Poly1305 whenever it is
# offered, also listed second, and AES-128-GCM only when it is all the client offers
if [[ -n $CLI_NOHW ]]; then
  SRV_CLI=$CLI_NOHW OS_WANT=TLS_CHACHA20_POLY1305_SHA256 \
    os_c "openssl s_client (AES-128-GCM first) -> clever server without AES instructions" 3 X25519MLKEM768 "printf 'no hw\\n'" 'no hw'
  SRV_CLI=$CLI_NOHW OS_CS=TLS_AES_128_GCM_SHA256 OS_WANT=TLS_AES_128_GCM_SHA256 \
    os_c "openssl s_client (AES-128-GCM only) -> clever server without AES instructions" 3 X25519MLKEM768 "printf 'aes only\\n'" 'aes only'
  SRV_CLI=$CLI_NOHW OS_WANT=TLS_CHACHA20_POLY1305_SHA256 \
    os_c "openssl s_client (AES-128-GCM first, X25519 share) -> clever server without AES instructions: HelloRetryRequest" 2 X25519:X25519MLKEM768 "printf 'retry no hw\\n'" 'retry no hw'
fi
# a client offering neither suite: handshake_failure, and the server reports a failure
P=$(free_port)
$CLI server --port $P --cert $C/ed25519.der --seed $C/ed25519.seed --groups 3 2>$T/s.err & sp=$!; pids+=($sp)
wait_listen $P
echo | $OSSL s_client -connect 127.0.0.1:$P -tls1_3 -groups X25519MLKEM768 -ciphersuites TLS_AES_256_GCM_SHA384 \
  -CAfile $C/ca.pem -servername localhost >$T/o.out 2>$T/o.err
wait $sp; src=$?
echo "== openssl s_client (AES-256-GCM only) -> clever server: refused"; show server $T/s.err; grep -i alert $T/o.err | head -2 | sed 's/^/    s_client: /'
ok=0; [[ $src -ne 0 ]] && grep -qi "handshake failure" $T/o.err && ok=1
verdict "openssl s_client (AES-256-GCM only) -> clever server: refused with handshake_failure" $ok

# ---- rustls ----
c_rs() { # name rustls-server-group-args client-args...
  local name=$1 rg=$2; shift 2
  local P; P=$(free_port)
  $PEER server --port $P --cert $C/ed25519.der --key $C/ed25519.key.der $rg 2>$T/s.err & local sp=$!; pids+=($sp)
  wait_listen $P
  $CLI client --port $P --anchor $C/ca.der --name localhost --message "hello rustls" "$@" 2>$T/c.err; local crc=$?
  wait $sp; local src=$?
  echo "== $name"; show client $T/c.err; show rustls $T/s.err
  local ok=0
  [[ $crc -eq 0 && $src -eq 0 ]] && ok=1
  verdict "$name" $ok
}
c_rs "clever client -> rustls server, X25519MLKEM768" "--group x25519mlkem768"
c_rs "clever client -> rustls server, X25519" "--group x25519" --groups 1
c_rs "clever client -> rustls server, X25519MLKEM768, KeyUpdate" "--group x25519mlkem768" --key-update
c_rs "clever client -> rustls server, X25519, KeyUpdate" "--group x25519" --key-update
c_rs "clever client (X25519 share) -> rustls server X25519MLKEM768: HelloRetryRequest" "--group x25519mlkem768" --groups 3 --shares 1 --key-update

rs_c() { # name server-groups rustls-group [rustls args] -- [server args]
  local name=$1 sg=$2 rg=$3; shift 3
  local rargs=() sargs=()
  while [[ $# -gt 0 && $1 != -- ]]; do rargs+=("$1"); shift; done
  [[ ${1:-} == -- ]] && shift
  sargs=("$@")
  local P; P=$(free_port)
  $CLI server --port $P --cert $C/ed25519.der --seed $C/ed25519.seed --groups $sg ${sargs[@]+"${sargs[@]}"} 2>$T/s.err & local sp=$!; pids+=($sp)
  wait_listen $P
  $PEER client --port $P --ca $C/ca.der --group $rg --message $'hello from rustls\n' ${rargs[@]+"${rargs[@]}"} >$T/r.out 2>$T/r.err; local crc=$?
  wait $sp; local src=$?
  echo "== $name"; show server $T/s.err; show rustls $T/r.err; show rustls-out $T/r.out
  local ok=0
  [[ $crc -eq 0 && $src -eq 0 ]] && ok=1
  verdict "$name" $ok
}
rs_c "rustls client -> clever server, X25519MLKEM768" 3 x25519mlkem768
rs_c "rustls client -> clever server, X25519" 3 x25519
rs_c "rustls client (KeyUpdate) -> clever server, X25519MLKEM768" 3 x25519mlkem768 --key-update
rs_c "rustls client (KeyUpdate) -> clever server --key-update, X25519" 3 x25519 --key-update -- --key-update

echo "== interop: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
