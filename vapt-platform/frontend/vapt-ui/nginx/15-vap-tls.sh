#!/bin/sh
# Make sure nginx has a TLS certificate. A certificate you provide (tls.crt + tls.key in
# /etc/nginx/certs) is used as is. Otherwise a self-signed one is generated for TLS_HOSTNAMES and
# regenerated whenever that list changes. Agents and the install script pin its fingerprint.
set -eu

CERT_DIR=/etc/nginx/certs
MARKER="$CERT_DIR/.vap-self-signed"
mkdir -p "$CERT_DIR"

case "${HTTP_MODE:-redirect}" in redirect|serve) ;; *) echo "HTTP_MODE must be redirect or serve" >&2; exit 1 ;; esac
case "${AGENT_HTTP:-on}" in on|off) ;; *) echo "AGENT_HTTP must be on or off" >&2; exit 1 ;; esac

names="${TLS_HOSTNAMES:-localhost}"
san=""
cn=""
for name in $(echo "$names" | tr ',' ' '); do
  [ -z "$cn" ] && cn="$name"
  case "$name" in
    *:*) entry="IP:$name" ;;         # IPv6 address
    *[!0-9.]*) entry="DNS:$name" ;;  # host name
    *) entry="IP:$name" ;;           # IPv4 address
  esac
  san="${san:+$san,}$entry"
done
case ",$san," in *",DNS:localhost,"*) ;; *) san="$san,DNS:localhost" ;; esac
case ",$san," in *",IP:127.0.0.1,"*) ;; *) san="$san,IP:127.0.0.1" ;; esac

if [ -s "$CERT_DIR/tls.crt" ] && [ -s "$CERT_DIR/tls.key" ]; then
  if [ ! -f "$MARKER" ] || [ "$(cat "$MARKER")" = "$san" ]; then
    exit 0  # your own certificate, or the generated one is still current
  fi
  echo "TLS_HOSTNAMES changed: regenerating the self-signed certificate"
fi

openssl req -x509 -newkey rsa:3072 -sha256 -days 825 -nodes \
  -keyout "$CERT_DIR/tls.key" -out "$CERT_DIR/tls.crt" \
  -subj "/CN=${cn:-vap.local}/O=VAP self-signed" \
  -addext "subjectAltName=$san" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth" >/dev/null 2>&1
chmod 600 "$CERT_DIR/tls.key"
chmod 644 "$CERT_DIR/tls.crt"
printf '%s' "$san" > "$MARKER"
echo "Generated a self-signed TLS certificate for: $san"
openssl x509 -in "$CERT_DIR/tls.crt" -noout -fingerprint -sha256
