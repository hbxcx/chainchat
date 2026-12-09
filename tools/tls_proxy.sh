#!/bin/bash
# Generate a self-signed TLS certificate (with LAN IP/domain SANs) for tools/tls_proxy.py
# Usage: bash tools/tls_proxy.sh <output dir> [extra LAN IP or domain ...]
# e.g.   bash tools/tls_proxy.sh ~/chainchat-tls 192.168.1.8
set -euo pipefail
OUT="${1:-$HOME/chainchat-tls}"
shift || true
mkdir -p "$OUT"

ALT="DNS.1 = localhost
IP.1  = 127.0.0.2"
n=2
for extra in "$@"; do
  case "$extra" in
    *[!0-9.]*) ALT="$ALT
DNS.$n = $extra" ;;
    *)         ALT="$ALT
IP.$n  = $extra" ;;
  esac
  n=$((n + 1))
done

CNF="$OUT/openssl.cnf"
cat > "$CNF" <<CNF
[req]
distinguished_name = dn
x509_extensions = v3_req
prompt = no
[dn]
CN = ChainChat Node
O  = ChainChat
[v3_req]
basicConstraints = critical,CA:TRUE
keyUsage = digitalSignature,keyEncipherment,keyCertSign
extendedKeyUsage = serverAuth
subjectAltName = @alt
[alt]
$ALT
CNF

openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
  -keyout "$OUT/key.pem" -out "$OUT/cert.pem" -config "$CNF" >/dev/null 2>&1
chmod 600 "$OUT/key.pem"
openssl x509 -in "$OUT/cert.pem" -noout -subject
openssl x509 -in "$OUT/cert.pem" -noout -text | grep -A2 "Subject Alternative Name"
echo "Certificate dir: $OUT"
