#!/bin/sh
# BABUSHKA SOC Lab private PKI generator.
#
# Creates a two-tier PKI entirely inside the repository (gateway/certs by default):
#   Root CA (offline) -> Intermediate Issuing CA -> per-service TLS leaf certs.
#
# Only the Root CA certificate is imported into client trust stores. Private keys
# are never mounted into application containers; only the TLS edge gateway reads
# the leaf keys. Generated material is ignored by git (*.crt, *.key, *.pem).
#
# Usage:
#   sh scripts/tls/generate-pki.sh                 # first generation; refuses to overwrite
#   sh scripts/tls/generate-pki.sh --leaves-only   # renew leaf certs, keep Root + Intermediate
#   sh scripts/tls/generate-pki.sh --force         # replace the entire PKI (re-trust Root CA)
#   sh scripts/tls/generate-pki.sh --out DIR       # choose another output directory
#
# Requires openssl (3.x recommended). On Windows use scripts/tls/generate-pki.ps1.

set -eu
umask 077

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
OUT="$REPO_ROOT/gateway/certs"
FORCE=0
LEAVES_ONLY=0

usage() {
  sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-2}"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --force) FORCE=1 ;;
    --leaves-only) LEAVES_ONLY=1 ;;
    --out)
      shift
      [ $# -gt 0 ] || { echo "error: --out requires a directory" >&2; exit 2; }
      OUT="$1"
      ;;
    -h|--help) usage 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage 2 ;;
  esac
  shift
done

command -v openssl >/dev/null 2>&1 || { echo "error: openssl is not installed" >&2; exit 1; }

ROOT_DAYS=3650
INTERMEDIATE_DAYS=1825
LEAF_DAYS=397
ORG="/O=BABUSHKA SOC Lab/OU=Security Operations"

# name|common name|additional SAN entries (localhost, tls-gateway, 127.0.0.1 and ::1 are always added)
SERVICES='
babushka|babushka.local|DNS:babushka-web,DNS:babushka-api,DNS:babushka.local
wazuh|wazuh.local|DNS:wazuh.dashboard,DNS:wazuh.manager,DNS:wazuh.indexer,DNS:wazuh.local
thehive|thehive.local|DNS:thehive,DNS:thehive.local
cortex|cortex.local|DNS:cortex,DNS:cortex.local
shuffle|shuffle.local|DNS:shuffle-frontend,DNS:shuffle-backend,DNS:shuffle.local
tracecat|tracecat.local|DNS:caddy,DNS:api,DNS:ui,DNS:tracecat.local
taxii|taxii.local|DNS:taxii,DNS:taxii.local
velociraptor|velociraptor.local|DNS:velociraptor,DNS:velociraptor.local
ollama|ollama.local|DNS:ollama,DNS:ollama.local
dfir|dfir.local|DNS:dfir,DNS:dfir.local
'

mkdir -p "$OUT"
OUT=$(CDPATH= cd -- "$OUT" && pwd)
STAGE="$OUT/.staging.$$"
cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT INT TERM
mkdir -p "$STAGE"

has_any_material() {
  for f in root-ca.crt root-ca.key intermediate-ca.crt intermediate-ca.key babushka.crt; do
    [ -f "$OUT/$f" ] && return 0
  done
  return 1
}

if [ "$LEAVES_ONLY" -eq 1 ]; then
  for f in root-ca.crt intermediate-ca.crt intermediate-ca.key; do
    [ -f "$OUT/$f" ] || { echo "error: --leaves-only needs existing $f in $OUT" >&2; exit 1; }
  done
  if [ "$FORCE" -eq 1 ]; then
    echo "error: --force and --leaves-only are mutually exclusive" >&2
    exit 2
  fi
elif [ "$FORCE" -eq 0 ] && has_any_material; then
  cat >&2 <<EOF
error: PKI material already exists in $OUT
Use --leaves-only to renew service certificates while keeping the trusted Root CA,
or --force to replace the complete PKI (clients must re-import the new Root CA).
EOF
  exit 1
fi

write_ca_extensions() {
  cat > "$STAGE/int.ext" <<'EOF'
[v3_ca]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always,issuer
EOF
}

if [ "$LEAVES_ONLY" -eq 0 ]; then
  echo "[pki] generating Root CA (RSA 4096, ${ROOT_DAYS} days)"
  openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out "$STAGE/root-ca.key"
  openssl req -x509 -new -sha256 -days "$ROOT_DAYS" \
    -key "$STAGE/root-ca.key" -out "$STAGE/root-ca.crt" \
    -subj "$ORG/CN=BABUSHKA SOC Lab Root CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -addext "authorityKeyIdentifier=keyid:always"

  echo "[pki] generating Intermediate Issuing CA (RSA 3072, ${INTERMEDIATE_DAYS} days)"
  write_ca_extensions
  openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$STAGE/intermediate-ca.key"
  openssl req -new -sha256 -key "$STAGE/intermediate-ca.key" \
    -out "$STAGE/intermediate-ca.csr" -subj "$ORG/CN=BABUSHKA SOC Lab Issuing CA"
  openssl x509 -req -sha256 -days "$INTERMEDIATE_DAYS" \
    -in "$STAGE/intermediate-ca.csr" \
    -CA "$STAGE/root-ca.crt" -CAkey "$STAGE/root-ca.key" \
    -set_serial "0x0$(openssl rand -hex 15)" \
    -extfile "$STAGE/int.ext" -extensions v3_ca -out "$STAGE/intermediate-ca.crt" 2>/dev/null

  cat "$STAGE/root-ca.crt" "$STAGE/intermediate-ca.crt" > "$STAGE/ca-bundle.pem"
fi

INT_CERT="$OUT/intermediate-ca.crt"
INT_KEY="$OUT/intermediate-ca.key"
if [ "$LEAVES_ONLY" -eq 0 ]; then
  INT_CERT="$STAGE/intermediate-ca.crt"
  INT_KEY="$STAGE/intermediate-ca.key"
fi

echo "[pki] issuing service certificates (RSA 2048, ${LEAF_DAYS} days)"
printf '%s\n' "$SERVICES" | while IFS='|' read -r name cn extra_san; do
  [ -n "$name" ] || continue
  [ -f "$INT_CERT" ] || { echo "error: issuing CA certificate missing" >&2; exit 1; }
  cat > "$STAGE/$name.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
subjectAltName=DNS:localhost,DNS:tls-gateway,IP:127.0.0.1,IP:::1,$extra_san
EOF
  openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$STAGE/$name.key"
  openssl req -new -sha256 -key "$STAGE/$name.key" -out "$STAGE/$name.csr" \
    -subj "$ORG/CN=$cn"
  openssl x509 -req -sha256 -days "$LEAF_DAYS" \
    -in "$STAGE/$name.csr" \
    -CA "$INT_CERT" -CAkey "$INT_KEY" \
    -set_serial "0x0$(openssl rand -hex 15)" \
    -extfile "$STAGE/$name.ext" -out "$STAGE/$name.leaf.crt" 2>/dev/null
  # Serve the leaf together with the intermediate so clients only need the Root CA.
  cat "$STAGE/$name.leaf.crt" "$INT_CERT" > "$STAGE/$name.crt"
  echo "  - $name ($cn)"
done

if [ "$LEAVES_ONLY" -eq 0 ]; then
  for f in root-ca.crt root-ca.key intermediate-ca.crt intermediate-ca.key ca-bundle.pem; do
    cp "$STAGE/$f" "$OUT/$f"
  done
  chmod 644 "$OUT/root-ca.crt" "$OUT/intermediate-ca.crt" "$OUT/ca-bundle.pem"
  chmod 600 "$OUT/root-ca.key" "$OUT/intermediate-ca.key"
fi

printf '%s\n' "$SERVICES" | while IFS='|' read -r name cn extra_san; do
  [ -n "$name" ] || continue
  cp "$STAGE/$name.crt" "$OUT/$name.crt"
  cp "$STAGE/$name.key" "$OUT/$name.key"
  chmod 644 "$OUT/$name.crt"
  chmod 600 "$OUT/$name.key"
done

# Provenance manifest for audits and documentation (public data only).
{
  echo "BABUSHKA SOC Lab Private PKI"
  echo "Generated (UTC): $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo "Root CA subject: $(openssl x509 -in "$OUT/root-ca.crt" -noout -subject | sed 's/^subject=//')"
  echo "Root CA SHA-256: $(openssl x509 -in "$OUT/root-ca.crt" -noout -fingerprint -sha256 | sed 's/^.*=//')"
  echo "Root CA notAfter: $(openssl x509 -in "$OUT/root-ca.crt" -noout -enddate | sed 's/^notAfter=//')"
  echo "Intermediate CA subject: $(openssl x509 -in "$OUT/intermediate-ca.crt" -noout -subject | sed 's/^subject=//')"
  echo "Intermediate CA SHA-256: $(openssl x509 -in "$OUT/intermediate-ca.crt" -noout -fingerprint -sha256 | sed 's/^.*=//')"
  echo "Intermediate CA notAfter: $(openssl x509 -in "$OUT/intermediate-ca.crt" -noout -enddate | sed 's/^notAfter=//')"
  echo ""
  printf '%s\n' "$SERVICES" | while IFS='|' read -r name cn extra_san; do
    [ -n "$name" ] || continue
    echo "[$name] $cn"
    echo "  SHA-256: $(openssl x509 -in "$OUT/$name.crt" -noout -fingerprint -sha256 | sed 's/^.*=//')"
    echo "  notAfter: $(openssl x509 -in "$OUT/$name.crt" -noout -enddate | sed 's/^notAfter=//')"
    echo "  SAN: localhost, tls-gateway, 127.0.0.1, ::1, $extra_san"
  done
} > "$OUT/manifest.txt"
chmod 644 "$OUT/manifest.txt"

# Self-check the chain before returning success.
openssl verify -CAfile "$OUT/root-ca.crt" -untrusted "$OUT/intermediate-ca.crt" "$OUT/babushka.crt" >/dev/null
for name in babushka wazuh thehive cortex shuffle tracecat taxii velociraptor ollama dfir; do
  openssl verify -CAfile "$OUT/root-ca.crt" -untrusted "$OUT/intermediate-ca.crt" "$OUT/$name.crt" >/dev/null
done

echo "[pki] done. Output: $OUT"
echo "[pki] Trust anchor for clients: $OUT/root-ca.crt"
echo "[pki] Next: restart the tls-gateway container, then import the Root CA into your browser/OS trust store."
