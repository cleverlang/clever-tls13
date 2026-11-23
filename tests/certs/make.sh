#!/usr/bin/env bash
# Test certificates (test keys only: never use them for anything else), made with the
# OpenSSL CLI and committed so tests are reproducible:
#   ca.{pem,der}             Ed25519 CA, self-signed ("clever-tls13 test CA")
#   ed25519.{pem,der}        server certificate, Ed25519, CN and SAN DNS:localhost, by the CA
#   ed25519.key.{pem,der}    its key (PKCS#8); ed25519.seed: the raw 32-byte private key
#   p256.{pem,der}           server certificate, ECDSA P-256, the same names, by the CA
#   p256.key.{pem,der}       its key (PKCS#8)
#   ca-p256.{pem,der}, ca-p256.key.pem   a P-256 CA, and ed25519-by-p256.{pem,der}: the
#                            Ed25519 server key certified by it (an ECDSA-signed certificate)
set -euo pipefail
cd "$(dirname "$0")"
O=${OPENSSL:-/opt/homebrew/bin/openssl}
days=36500
$O genpkey -algorithm ed25519 -out ca.key.pem
$O req -x509 -new -key ca.key.pem -subj "/CN=clever-tls13 test CA" -days $days -out ca.pem \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign"
srv() { # name keyalg-args ca-cert ca-key
  local name=$1; shift; local cacert=$1 cakey=$2; shift 2
  [[ -f $name.key.pem ]] || $O genpkey "$@" -out $name.key.pem
  $O req -new -key $name.key.pem -subj "/CN=localhost" -out $name.csr
  $O x509 -req -in $name.csr -CA $cacert -CAkey $cakey -CAcreateserial -days $days -out $name.pem \
    -extfile <(printf 'subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n')
  rm -f $name.csr
}
srv ed25519 ca.pem ca.key.pem -algorithm ed25519
srv p256 ca.pem ca.key.pem -algorithm EC -pkeyopt ec_paramgen_curve:P-256
$O genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca-p256.key.pem
$O req -x509 -new -key ca-p256.key.pem -subj "/CN=clever-tls13 test CA P-256" -days $days -out ca-p256.pem \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign"
cp ed25519.key.pem ed25519-by-p256.key.pem
srv ed25519-by-p256 ca-p256.pem ca-p256.key.pem
rm -f ed25519-by-p256.key.pem *.srl
for c in ca ed25519 p256 ca-p256 ed25519-by-p256; do $O x509 -in $c.pem -outform DER -out $c.der; done
for k in ed25519 p256; do $O pkey -in $k.key.pem -outform DER -out $k.key.der; done
# the raw Ed25519 seed: the last 32 bytes of the 48-byte PKCS#8 encoding
tail -c 32 ed25519.key.der > ed25519.seed
echo "certs: $(ls *.der | tr '\n' ' ')"
