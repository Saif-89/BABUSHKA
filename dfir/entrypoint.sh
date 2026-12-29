#!/bin/bash
set -euo pipefail

SERVER_CONFIG="${VELOX_SERVER_CONFIG:-/velociraptor/server.config.yaml}"
API_CONFIG="${VELOX_API_CONFIG:-/velociraptor/api.config.yaml}"
VELOX_BIN="${VELOX_BIN:-/usr/local/bin/velociraptor}"

echo "dfir: waiting for Velociraptor server config at ${SERVER_CONFIG}"
for i in $(seq 1 90); do
  if [ -s "${SERVER_CONFIG}" ]; then break; fi
  sleep 2
done
if [ ! -s "${SERVER_CONFIG}" ]; then
  echo "dfir: server config never appeared; staying alive without DFIR API" >&2
  exec tail -f /dev/null
fi

# The API client certificate is signed with the server CA that is already
# present in the generated server config.
if [ ! -s "${API_CONFIG}" ]; then
  echo "dfir: generating API client config"
  # The API client certificate maps to an existing Velociraptor user; the image
  # bootstraps the built-in "admin" user, so the API config must use that name.
  "${VELOX_BIN}" --nobanner --config "${SERVER_CONFIG}" config api_client --name admin --role administrator "${API_CONFIG}" || true
fi

# The API client config inherits the server's bind address (0.0.0.0). The wrapper
# runs in its own container, so point it at the Velociraptor service name.
sed -i 's/^api_connection_string: 0\.0\.0\.0:/api_connection_string: velociraptor:/' "${API_CONFIG}"

exec node /app/server.mjs
