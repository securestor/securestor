#!/usr/bin/env sh
# Creates self-signed certificates for TESTING the ha profile in ./certs, with
# a new certificate authority of its own. Use real certificates in production.
# Existing certificates are kept.
set -eu
umask 077

cd "$(dirname "$0")/.."
if [ -e certs/server-key.pem ]; then
  echo "certs/ already holds certificates; delete them first to create new ones." >&2
  exit 1
fi
mkdir -p certs
cd certs
DAYS="${DAYS:-365}"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

openssl req -x509 -newkey rsa:3072 -nodes -days "$DAYS" -subj "/O=SecureStor/CN=SecureStor test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout ca-key.pem -out ca-cert.pem 2>/dev/null

issue() { # name, common name, extensions
  openssl req -newkey rsa:3072 -nodes -subj "/O=SecureStor/CN=$2" -keyout "$1-key.pem" -out "$tmp/$1.csr" 2>/dev/null
  printf '%s\n' "$3" > "$tmp/$1.ext"
  openssl x509 -req -in "$tmp/$1.csr" -CA ca-cert.pem -CAkey ca-key.pem -CAserial "$tmp/serial" -CAcreateserial \
    -days "$DAYS" -extfile "$tmp/$1.ext" -out "$1-cert.pem" 2>/dev/null
}
issue server localhost "subjectAltName=DNS:localhost,DNS:securestor.local,DNS:*.securestor.local,IP:127.0.0.1
extendedKeyUsage=serverAuth"
issue client securestor-client "extendedKeyUsage=clientAuth"
cat server-cert.pem ca-cert.pem > cert-chain.pem
cat client-cert.pem client-key.pem > client-combined.pem
echo "Generating Diffie-Hellman parameters (can take a minute)..."
openssl dhparam -out dhparam.pem 2048 2>/dev/null
echo "Created test certificates in ./certs, valid for $DAYS days."
